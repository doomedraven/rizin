// SPDX-FileCopyrightText: 2020 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_core.h>
#include <rz_io.h>
#include <rz_util.h>
#include "minunit.h"
#include "test_config.h"
#include "analysis_private.h"

#include "test_analysis_block_invars.inl"

static void setup_types_db(RzTypeDB *typedb) {
	RzBaseType *b_int_t = rz_type_base_type_new(RZ_BASE_TYPE_KIND_ATOMIC);
	if (!b_int_t) {
		return;
	}
	b_int_t->name = strdup("int");
	b_int_t->size = 32;
	rz_type_db_save_base_type(typedb, b_int_t);
}

static void setup_sdb_for_function(Sdb *res) {
	sdb_set(res, "ExitProcess", "func");
	sdb_num_set(res, "func.ExitProcess.args", 0);
	sdb_set(res, "func.ExitProcess.ret", "void");
	sdb_set(res, "ReadFile", "func");
	sdb_num_set(res, "func.ReadFile.args", 0);
	sdb_set(res, "func.ReadFile.ret", "void");
	sdb_set(res, "memcpy", "func");
	sdb_num_set(res, "func.memcpy.args", 0);
	sdb_set(res, "func.memcpy.ret", "void");
	sdb_set(res, "strchr", "func");
	sdb_num_set(res, "func.strchr.args", 0);
	sdb_set(res, "func.strchr.ret", "void");
	sdb_set(res, "__stack_chk_fail", "func");
	sdb_num_set(res, "func.__stack_chk_fail.args", 0);
	sdb_set(res, "func.__stack_chk_fail.ret", "void");
	sdb_set(res, "WSAStartup", "func");
	sdb_num_set(res, "func.WSAStartup.args", 0);
	sdb_set(res, "func.WSAStartup.ret", "void");
	sdb_set(res, "exit", "func");
	sdb_num_set(res, "func.exit.args", 0);
	sdb_set(res, "func.exit.ret", "void");
	sdb_set(res, "atoi", "func");
	sdb_num_set(res, "func.atoi.args", 0);
	sdb_set(res, "func.atoi.ret", "int");
}

bool ht_up_count(void *user, const ut64 k, const void *v) {
	size_t *count = user;
	(*count)++;
	return true;
}

bool ht_sp_count(void *user, const char *k, const void *v) {
	size_t *count = user;
	(*count)++;
	return true;
}

static bool function_check_invariants(RzAnalysis *analysis) {
	if (!block_check_invariants(analysis)) {
		return false;
	}

	RzListIter *it;
	RzAnalysisFunction *fcn;
	rz_list_foreach (analysis->fcns, it, fcn) {
		mu_assert_ptreq(ht_up_find(analysis->ht_addr_fun, fcn->addr, NULL), fcn, "function in addr ht");
		mu_assert_ptreq(ht_sp_find(analysis->ht_name_fun, fcn->name, NULL), fcn, "function in name ht");
	}

	size_t addr_count = 0;
	ht_up_foreach(analysis->ht_addr_fun, ht_up_count, &addr_count);
	mu_assert_eq(addr_count, rz_list_length(analysis->fcns), "function addr ht count");

	size_t name_count = 0;
	ht_sp_foreach(analysis->ht_name_fun, ht_sp_count, &name_count);
	mu_assert_eq(name_count, rz_list_length(analysis->fcns), "function name ht count");

	return true;
}

#define check_invariants function_check_invariants
#define check_leaks      block_check_leaks

#define assert_invariants(analysis) \
	do { \
		if (!check_invariants(analysis)) { \
			return false; \
		} \
	} while (0)
#define assert_leaks(analysis) \
	do { \
		if (!check_leaks(analysis)) { \
			return false; \
		} \
	} while (0)

bool test_rz_analysis_function_relocate() {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	assert_invariants(analysis);

	RzAnalysisFunction *fa = rz_analysis_create_function(analysis, "do_something", 0x1337, RZ_ANALYSIS_FCN_TYPE_NULL);
	assert_invariants(analysis);
	RzAnalysisFunction *fb = rz_analysis_create_function(analysis, "do_something_else", 0xdeadbeef, RZ_ANALYSIS_FCN_TYPE_NULL);
	assert_invariants(analysis);
	rz_analysis_create_function(analysis, "do_something_different", 0xc0ffee, RZ_ANALYSIS_FCN_TYPE_NULL);
	assert_invariants(analysis);

	bool success = rz_analysis_function_relocate(fa, fb->addr);
	assert_invariants(analysis);
	mu_assert_false(success, "failed relocate");
	mu_assert_eq(fa->addr, 0x1337, "failed relocate addr");

	success = rz_analysis_function_relocate(fa, 0x1234);
	assert_invariants(analysis);
	mu_assert_true(success, "successful relocate");
	mu_assert_eq(fa->addr, 0x1234, "successful relocate addr");

	assert_leaks(analysis);
	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_analysis_function_labels() {
	RzAnalysis *analysis = rz_analysis_new(NULL);

	RzAnalysisFunction *f = rz_analysis_create_function(analysis, "do_something", 0x1337, RZ_ANALYSIS_FCN_TYPE_NULL);

	bool s = rz_analysis_function_set_label(f, "smartfriend", 0x1339);
	mu_assert_true(s, "set label");
	s = rz_analysis_function_set_label(f, "stray", 0x133c);
	mu_assert_true(s, "set label");
	s = rz_analysis_function_set_label(f, "the", 0x1340);
	mu_assert_true(s, "set label");
	s = rz_analysis_function_set_label(f, "stray", 0x1234);
	mu_assert_false(s, "set label (existing name)");
	s = rz_analysis_function_set_label(f, "henlo", 0x133c);
	mu_assert_false(s, "set label (existing addr)");

	ut64 addr = rz_analysis_function_get_label(f, "smartfriend");
	mu_assert_eq(addr, 0x1339, "get label");
	addr = rz_analysis_function_get_label(f, "stray");
	mu_assert_eq(addr, 0x133c, "get label");
	addr = rz_analysis_function_get_label(f, "skies");
	mu_assert_eq(addr, UT64_MAX, "get label (unknown)");

	const char *name = rz_analysis_function_get_label_at(f, 0x1339);
	mu_assert_streq(name, "smartfriend", "get label at");
	name = rz_analysis_function_get_label_at(f, 0x133c);
	mu_assert_streq(name, "stray", "get label at");
	name = rz_analysis_function_get_label_at(f, 0x1234);
	mu_assert_null(name, "get label at (unknown)");

	rz_analysis_function_delete_label(f, "stray");
	addr = rz_analysis_function_get_label(f, "stray");
	mu_assert_eq(addr, UT64_MAX, "get label (deleted)");
	name = rz_analysis_function_get_label_at(f, 0x133c);
	mu_assert_null(name, "get label at (deleted)");
	addr = rz_analysis_function_get_label(f, "smartfriend");
	mu_assert_eq(addr, 0x1339, "get label (unaffected by delete)");
	name = rz_analysis_function_get_label_at(f, 0x1339);
	mu_assert_streq(name, "smartfriend", "get label at (unaffected by delete)");

	rz_analysis_function_delete_label_at(f, 0x1340);
	addr = rz_analysis_function_get_label(f, "the");
	mu_assert_eq(addr, UT64_MAX, "get label (deleted)");
	name = rz_analysis_function_get_label_at(f, 0x340);
	mu_assert_null(name, "get label at (deleted)");
	addr = rz_analysis_function_get_label(f, "smartfriend");
	mu_assert_eq(addr, 0x1339, "get label (unaffected by delete)");
	name = rz_analysis_function_get_label_at(f, 0x1339);
	mu_assert_streq(name, "smartfriend", "get label at (unaffected by delete)");

	rz_analysis_free(analysis);
	mu_end;
}

bool test_dll_names(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");

	setup_types_db(typedb);
	Sdb *sdb = sdb_new0();
	setup_sdb_for_function(sdb);
	rz_serialize_callables_load(sdb, typedb, NULL);
	sdb_free(sdb);

	char *s;

	s = rz_analysis_function_name_guess(typedb, "sub.KERNEL32.dll_ExitProcess");
	mu_assert_notnull(s, "dll_ should be ignored");
	mu_assert_streq(s, "ExitProcess", "dll_ should be ignored");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "sub.dll_ExitProcess_32");
	mu_assert_notnull(s, "number should be ignored");
	mu_assert_streq(s, "ExitProcess", "number should be ignored");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "sym.imp.KERNEL32.dll_ReadFile");
	mu_assert_notnull(s, "dll_ and number should be ignored case 1");
	mu_assert_streq(s, "ReadFile", "dll_ and number should be ignored case 1");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "sub.VCRUNTIME14.dll_memcpy");
	mu_assert_notnull(s, "dll_ and number should be ignored case 2");
	mu_assert_streq(s, "memcpy", "dll_ and number should be ignored case 2");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "sub.KERNEL32.dll_ExitProcess_32");
	mu_assert_notnull(s, "dll_ and number should be ignored case 3");
	mu_assert_streq(s, "ExitProcess", "dll_ and number should be ignored case 3");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "WS2_32.dll_WSAStartup");
	mu_assert_notnull(s, "dll_ and number should be ignored case 4");
	mu_assert_streq(s, "WSAStartup", "dll_ and number should be ignored case 4");
	free(s);

	rz_type_db_free(typedb);
	mu_end;
}

bool test_ignore_prefixes(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");

	setup_types_db(typedb);
	Sdb *sdb = sdb_new0();
	setup_sdb_for_function(sdb);
	rz_serialize_callables_load(sdb, typedb, NULL);
	sdb_free(sdb);

	char *s;

	s = rz_analysis_function_name_guess(typedb, "fcn.KERNEL32.dll_ExitProcess_32");
	mu_assert_null(s, "fcn. names should be ignored");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "loc.KERNEL32.dll_ExitProcess_32");
	mu_assert_null(s, "loc. names should be ignored");
	free(s);

	rz_type_db_free(typedb);
	mu_end;
}

bool test_remove_rz_prefixes(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");

	setup_types_db(typedb);
	Sdb *sdb = sdb_new0();
	setup_sdb_for_function(sdb);
	rz_serialize_callables_load(sdb, typedb, NULL);
	sdb_free(sdb);

	char *s;

	s = rz_analysis_function_name_guess(typedb, "sym.imp.ExitProcess");
	mu_assert_notnull(s, "sym.imp should be ignored");
	mu_assert_streq(s, "ExitProcess", "sym.imp should be ignored");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "sym.imp.fcn.ExitProcess");
	mu_assert_notnull(s, "sym.imp.fcn should be ignored");
	mu_assert_streq(s, "ExitProcess", "sym.imp.fcn should be ignored");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "longprefix.ExitProcess");
	mu_assert_null(s, "prefixes longer than 3 should not be ignored");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "flirt.ExitProcess");
	mu_assert_notnull(s, "flirt. prefix should be ignored");
	mu_assert_streq(s, "ExitProcess", "flirt.ExitProcess should resolve to ExitProcess");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "flirt._strchr");
	mu_assert_notnull(s, "flirt._ prefix should be ignored");
	mu_assert_streq(s, "strchr", "flirt._strchr should resolve to strchr");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "flirt.exit_1");
	mu_assert_notnull(s, "flirt.exit_1 duplicate suffix should resolve");
	mu_assert_streq(s, "exit", "flirt.exit_1 should resolve to exit");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "flirt.atoi_2");
	mu_assert_notnull(s, "flirt.atoi_2 duplicate suffix should resolve");
	mu_assert_streq(s, "atoi", "flirt.atoi_2 should resolve to atoi");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "flirt.ExitProcess_1");
	mu_assert_notnull(s, "flirt.ExitProcess_1 duplicate suffix should resolve");
	mu_assert_streq(s, "ExitProcess", "flirt.ExitProcess_1 should resolve to ExitProcess");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "flirt._strchr_1");
	mu_assert_notnull(s, "flirt._strchr_1 should strip leading _ and duplicate suffix");
	mu_assert_streq(s, "strchr", "flirt._strchr_1 should resolve to strchr");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "flirt.__stack_chk_fail_1");
	mu_assert_notnull(s, "flirt.__stack_chk_fail_1 should resolve");
	mu_assert_streq(s, "__stack_chk_fail", "flirt.__stack_chk_fail_1 should resolve to __stack_chk_fail");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "sub.flirt.exit_123");
	mu_assert_null(s, "sub. autonamed wrapper should not resolve via flirt duplicate suffix stripping");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "flirt.");
	mu_assert_null(s, "bare flirt. prefix should not match");
	free(s);

	mu_assert_true(rz_analysis_function_is_autonamed("flirt.ExitProcess"), "flirt.* is autonamed");
	mu_assert_false(rz_analysis_function_is_autonamed("ExitProcess"), "plain symbol is not autonamed");

	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "rz_analysis_new");
	mu_assert_true(rz_analysis_noreturn_add(analysis, "custom_noret_only", UT64_MAX), "add custom noreturn");
	RzAnalysisFunction *nf = rz_analysis_create_function(analysis, "flirt.custom_noret_only", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(nf, "create flirt noreturn fcn");
	mu_assert_true(rz_analysis_noreturn_at(analysis, 0x1000), "flirt.* resolves sdb_noret-only noreturn function");

	mu_assert_true(rz_type_func_noreturn_add(analysis->typedb, "exit"), "add typedb noreturn exit");
	RzAnalysisFunction *nf_dup = rz_analysis_create_function(analysis, "flirt.exit_1", 0x2000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(nf_dup, "create duplicate flirt noreturn fcn");
	mu_assert_true(rz_analysis_noreturn_at(analysis, 0x2000), "flirt.exit_1 resolves typedb noreturn function");

	RzAnalysisFunction *nf_nested = rz_analysis_create_function(analysis, "flirt.reloc.custom_noret_only", 0x3000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(nf_nested, "create nested prefixed noreturn fcn");
	mu_assert_true(rz_analysis_noreturn_at(analysis, 0x3000), "iterative prefix stripping resolves nested flirt.reloc.*");

	RzCallable *atoi_c = rz_type_func_new(analysis->typedb, "atoi", NULL);
	mu_assert_notnull(atoi_c, "create atoi callable");
	mu_assert_true(rz_type_func_save(analysis->typedb, atoi_c), "save atoi callable");
	RzAnalysisFunction *f_atoi = rz_analysis_create_function(analysis, "flirt.atoi_2", 0x4000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(f_atoi, "create flirt.atoi_2 fcn");
	mu_assert_false(rz_analysis_noreturn_at(analysis, 0x4000), "non-noreturn flirt.atoi_2 is not marked noreturn");
	rz_analysis_free(analysis);
	rz_type_db_free(typedb);
	mu_end;
}

bool test_autonames(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");

	setup_types_db(typedb);
	Sdb *sdb = sdb_new0();
	setup_sdb_for_function(sdb);
	rz_serialize_callables_load(sdb, typedb, NULL);
	sdb_free(sdb);

	char *s;

	s = rz_analysis_function_name_guess(typedb, "sub.strchr_123");
	mu_assert_null(s, "function that calls common fcns shouldn't be identified as such");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "sub.__strchr_123");
	mu_assert_null(s, "initial _ should not confuse the api");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "sub.__stack_chk_fail_740");
	mu_assert_null(s, "initial _ should not confuse the api");
	free(s);

	s = rz_analysis_function_name_guess(typedb, "sym.imp.strchr");
	mu_assert_notnull(s, "sym.imp. should be ignored");
	mu_assert_streq(s, "strchr", "strchr should be identified");
	free(s);

	rz_type_db_free(typedb);
	mu_end;
}

bool test_initial_underscore(void) {
	RzTypeDB *typedb = rz_type_db_new();
	mu_assert_notnull(typedb, "Couldn't create new RzTypeDB");

	setup_types_db(typedb);
	Sdb *sdb = sdb_new0();
	setup_sdb_for_function(sdb);
	rz_serialize_callables_load(sdb, typedb, NULL);
	sdb_free(sdb);

	char *s;

	s = rz_analysis_function_name_guess(typedb, "sym._strchr");
	mu_assert_notnull(s, "sym._ should be ignored");
	mu_assert_streq(s, "strchr", "strchr should be identified");
	free(s);

	rz_type_db_free(typedb);
	mu_end;
}

bool test_rz_analysis_function_set_type() {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_use(analysis, "x86");
	rz_analysis_set_bits(analysis, 32);
	rz_analysis_cc_set(analysis, "eax sectarian(ecx, edx, stack)");
	rz_type_db_purge(analysis->typedb);
	const char *types_dir = TEST_BUILD_TYPES_DIR;
	rz_type_db_init(analysis->typedb, types_dir, "x86", 32, "linux");

	// Only setup here
	RzAnalysisFunction *f = rz_analysis_create_function(analysis, "postcard", 0x100, RZ_ANALYSIS_FCN_TYPE_NULL);
	RzAnalysisVarStorage stor = { 0 };
	stor.type = RZ_ANALYSIS_VAR_STORAGE_REG;
	stor.reg = "edx";
	rz_analysis_function_set_var(f, &stor, NULL, 4, "oldarg0");
	stor.type = RZ_ANALYSIS_VAR_STORAGE_REG;
	stor.reg = "ecx";
	rz_analysis_function_set_var(f, &stor, NULL, 4, "oldarg1");
	stor.type = RZ_ANALYSIS_VAR_STORAGE_STACK;
	stor.stack_off = 1000;
	rz_analysis_function_set_var(f, &stor, NULL, 4, "oldarg2");
	stor.type = RZ_ANALYSIS_VAR_STORAGE_STACK;
	stor.stack_off = -8;
	rz_analysis_function_set_var(f, &stor, NULL, 4, "oldvar");
	mu_assert_eq(rz_pvector_len(&f->vars), 4, "initial vars");
	// The order in the vars vector is allowed to be different. It is only assumed here because
	// it is currently deterministic and this simplifies the test code.
	RzAnalysisVar *var = rz_pvector_at(&f->vars, 0);
	mu_assert_streq(var->name, "oldarg0", "var name");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_REG, "var storage type");
	mu_assert_streq(var->storage.reg, "edx", "var storage reg");
	mu_assert_eq(var->type->kind, RZ_TYPE_KIND_IDENTIFIER, "var type kind");
	mu_assert_streq(var->type->identifier.name, "int32_t", "var type");
	var = rz_pvector_at(&f->vars, 1);
	mu_assert_streq(var->name, "oldarg1", "var name");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_REG, "var storage type");
	mu_assert_streq(var->storage.reg, "ecx", "var storage reg");
	mu_assert_eq(var->type->kind, RZ_TYPE_KIND_IDENTIFIER, "var type kind");
	mu_assert_streq(var->type->identifier.name, "int32_t", "var type");
	var = rz_pvector_at(&f->vars, 2);
	mu_assert_streq(var->name, "oldarg2", "var name");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_STACK, "var storage type");
	mu_assert_eq(var->storage.stack_off, 1000, "var storage stack");
	mu_assert_eq(var->type->kind, RZ_TYPE_KIND_IDENTIFIER, "var type kind");
	mu_assert_streq(var->type->identifier.name, "int32_t", "var type");
	var = rz_pvector_at(&f->vars, 3);
	mu_assert_streq(var->name, "oldvar", "var name");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_STACK, "var storage type");
	mu_assert_eq(var->storage.stack_off, -8, "var storage stack");
	mu_assert_eq(var->type->kind, RZ_TYPE_KIND_IDENTIFIER, "var type kind");
	mu_assert_streq(var->type->identifier.name, "int32_t", "var type");
	f->is_noreturn = true;

	RzCallable *c = rz_type_callable_new("nopartofme");
	rz_type_callable_arg_add(c, rz_type_callable_arg_new(analysis->typedb, "arg0", rz_type_identifier_of_base_type_str(analysis->typedb, "uint8_t")));
	rz_type_callable_arg_add(c, rz_type_callable_arg_new(analysis->typedb, "arg1", rz_type_identifier_of_base_type_str(analysis->typedb, "uint32_t")));
	rz_type_callable_arg_add(c, rz_type_callable_arg_new(analysis->typedb, "arg2", rz_type_identifier_of_base_type_str(analysis->typedb, "int64_t")));
	rz_type_callable_arg_add(c, rz_type_callable_arg_new(analysis->typedb, "arg3", rz_type_identifier_of_base_type_str(analysis->typedb, "uint32_t")));
	c->noret = false;
	c->ret = rz_type_identifier_of_base_type_str(analysis->typedb, "uint16_t");
	c->cc = rz_str_dup("sectarian");

	// Actual testing
	rz_analysis_function_set_type(analysis, f, c);
	rz_type_callable_free(c);
	mu_assert_streq(f->cc, "sectarian", "cc");
	mu_assert_eq(rz_pvector_len(&f->vars), 5, "initial vars");
	// Expected: only the var that was not an arg from before still exists, all
	// args have been replaced by the ones from the callable.
	// See note about the ordering above
	var = rz_pvector_at(&f->vars, 0);
	mu_assert_streq(var->name, "oldvar", "var name");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_STACK, "var storage type");
	mu_assert_eq(var->storage.stack_off, -8, "var storage stack");
	mu_assert_eq(var->type->kind, RZ_TYPE_KIND_IDENTIFIER, "var type kind");
	mu_assert_streq(var->type->identifier.name, "int32_t", "var type");
	var = rz_pvector_at(&f->vars, 1);
	mu_assert_streq(var->name, "arg0", "var name");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_REG, "var storage type");
	mu_assert_streq(var->storage.reg, "ecx", "var storage reg");
	mu_assert_eq(var->type->kind, RZ_TYPE_KIND_IDENTIFIER, "var type kind");
	mu_assert_streq(var->type->identifier.name, "uint8_t", "var type");
	var = rz_pvector_at(&f->vars, 2);
	mu_assert_streq(var->name, "arg1", "var name");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_REG, "var storage type");
	mu_assert_streq(var->storage.reg, "edx", "var storage reg");
	mu_assert_eq(var->type->kind, RZ_TYPE_KIND_IDENTIFIER, "var type kind");
	mu_assert_streq(var->type->identifier.name, "uint32_t", "var type");
	var = rz_pvector_at(&f->vars, 3);
	mu_assert_streq(var->name, "arg2", "var name");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_STACK, "var storage type");
	mu_assert_eq(var->storage.stack_off, 4, "var storage stack");
	mu_assert_eq(var->type->kind, RZ_TYPE_KIND_IDENTIFIER, "var type kind");
	mu_assert_streq(var->type->identifier.name, "int64_t", "var type");
	var = rz_pvector_at(&f->vars, 4);
	mu_assert_streq(var->name, "arg3", "var name");
	mu_assert_eq(var->storage.type, RZ_ANALYSIS_VAR_STORAGE_STACK, "var storage type");
	mu_assert_eq(var->storage.stack_off, 12, "var storage stack");
	mu_assert_eq(var->type->kind, RZ_TYPE_KIND_IDENTIFIER, "var type kind");
	mu_assert_streq(var->type->identifier.name, "uint32_t", "var type");

	mu_assert_notnull(f->ret_type, "ret type");
	mu_assert_eq(f->ret_type->kind, RZ_TYPE_KIND_IDENTIFIER, "ret type kind");
	mu_assert_streq(f->ret_type->identifier.name, "uint16_t", "ret type");

	rz_analysis_free(analysis);
	mu_end;
}

static bool test_rz_analysis_function_set_type_str(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "analysis should be created");
	mu_assert_true(rz_analysis_use(analysis, "x86"), "use x86");
	mu_assert_true(rz_analysis_set_bits(analysis, 32), "set 32 bits");
	rz_analysis_cc_set(analysis, "eax sectarian(ecx, edx, stack)");
	rz_type_db_purge(analysis->typedb);
	rz_type_db_init(analysis->typedb, TEST_BUILD_TYPES_DIR, "x86", 32, "linux");

	RzAnalysisFunction *f = rz_analysis_create_function(analysis, "str_fn", 0x200, RZ_ANALYSIS_FCN_TYPE_NULL);
	mu_assert_notnull(f, "function should be created");

	mu_assert_true(rz_analysis_function_set_type_str(analysis, f, "uint32_t str_fn(uint8_t a, uint32_t b);"),
		"valid signature sets callable type");
	mu_assert_notnull(f->ret_type, "ret type set");
	mu_assert_eq(rz_pvector_len(&f->vars), 2, "two typed arguments");

	mu_assert_false(rz_analysis_function_set_type_str(analysis, f, "int not_a_callable;"),
		"non-callable declaration rejected cleanly");
	mu_assert_false(rz_analysis_function_set_type_str(analysis, f, "int broken_fn(struct );"),
		"malformed signature rejected cleanly");

	RzAnalysisFunction *dot_fn = rz_analysis_create_function(analysis, "foo.bar", 0x300, RZ_ANALYSIS_FCN_TYPE_NULL);
	mu_assert_notnull(dot_fn, "dotted function created");
	mu_assert_true(rz_analysis_function_set_type_str(analysis, dot_fn, "void foo.bar();"),
		"dotted empty-param signature accepted");
	mu_assert_true(rz_analysis_function_set_type_str(analysis, dot_fn, "char foo.bar(int a, ...);"),
		"dotted signature can be updated");
	mu_assert_false(rz_type_func_exist(analysis->typedb, "bar"),
		"dotted function name does not leak truncated callable");

	// Dotted function whose trailing suffix collides with an existing callable in typedb
	rz_type_func_delete(analysis->typedb, "strlen");
	RzCallable *orig_strlen = rz_type_func_new(analysis->typedb, "strlen",
		rz_type_identifier_of_base_type_str(analysis->typedb, "uint32_t"));
	mu_assert_notnull(orig_strlen, "orig strlen callable created");
	mu_assert_true(rz_type_callable_arg_add(orig_strlen,
			       rz_type_callable_arg_new(analysis->typedb, "s",
				       rz_type_identifier_of_base_type_str(analysis->typedb, "uint32_t"))),
		"orig strlen arg added");
	mu_assert_true(rz_type_func_save(analysis->typedb, orig_strlen), "orig strlen saved in typedb");

	RzAnalysisFunction *sym_strlen = rz_analysis_create_function(analysis, "sym.strlen", 0x400, RZ_ANALYSIS_FCN_TYPE_NULL);
	mu_assert_notnull(sym_strlen, "sym.strlen function created");
	mu_assert_true(rz_analysis_function_set_type_str(analysis, sym_strlen, "int sym.strlen(int custom_arg);"),
		"dotted function colliding with existing callable succeeds");
	mu_assert_notnull(sym_strlen->ret_type, "sym.strlen ret type set");
	mu_assert_eq(sym_strlen->ret_type->kind, RZ_TYPE_KIND_IDENTIFIER, "sym.strlen ret type is identifier");
	mu_assert_streq(sym_strlen->ret_type->identifier.name, "int", "sym.strlen ret type is int");
	mu_assert_eq(rz_pvector_len(&sym_strlen->vars), 1, "sym.strlen has one typed argument");
	RzAnalysisVar *custom_var = rz_pvector_at(&sym_strlen->vars, 0);
	mu_assert_notnull(custom_var, "sym.strlen custom_arg var exists");
	mu_assert_streq(custom_var->name, "custom_arg", "sym.strlen arg name applied");
	RzCallable *after_strlen = rz_type_func_get(analysis->typedb, "strlen");
	mu_assert_ptreq(after_strlen, orig_strlen, "existing strlen callable preserved intact");
	mu_assert_eq(rz_pvector_len(after_strlen->args), 1, "existing strlen arg count preserved");
	RzCallableArg *orig_arg = rz_pvector_at(after_strlen->args, 0);
	mu_assert_streq(orig_arg->name, "s", "existing strlen arg name preserved");

	// Failing and non-callable parses on colliding dotted names also preserve the original callable
	mu_assert_false(rz_analysis_function_set_type_str(analysis, sym_strlen, "int sym.strlen(struct );"),
		"malformed colliding dotted signature fails cleanly");
	mu_assert_ptreq(rz_type_func_get(analysis->typedb, "strlen"), orig_strlen,
		"existing strlen callable preserved after parse error");
	mu_assert_false(rz_analysis_function_set_type_str(analysis, sym_strlen, "int (*sym.strlen)(int a);"),
		"non-callable colliding dotted signature fails cleanly");
	mu_assert_ptreq(rz_type_func_get(analysis->typedb, "strlen"), orig_strlen,
		"existing strlen callable preserved after non-callable declaration");

	// Multi-dot name (e.g. sym.imp.printf) colliding with pre-existing callable
	rz_type_func_delete(analysis->typedb, "printf");
	RzCallable *orig_printf = rz_type_func_new(analysis->typedb, "printf",
		rz_type_identifier_of_base_type_str(analysis->typedb, "int32_t"));
	mu_assert_notnull(orig_printf, "orig printf callable created");
	mu_assert_true(rz_type_func_save(analysis->typedb, orig_printf), "orig printf saved in typedb");
	RzAnalysisFunction *imp_printf = rz_analysis_create_function(analysis, "sym.imp.printf", 0x500, RZ_ANALYSIS_FCN_TYPE_NULL);
	mu_assert_notnull(imp_printf, "sym.imp.printf function created");
	mu_assert_true(rz_analysis_function_set_type_str(analysis, imp_printf, "int sym.imp.printf(int fmt, int val);"),
		"multi-dot colliding function signature succeeds");
	mu_assert_eq(rz_pvector_len(&imp_printf->vars), 2, "sym.imp.printf has two typed arguments");
	mu_assert_ptreq(rz_type_func_get(analysis->typedb, "printf"), orig_printf,
		"existing printf callable preserved intact");

	// Function with NULL name must not crash
	RzAnalysisFunction *unnamed = rz_analysis_function_new(analysis);
	mu_assert_notnull(unnamed, "unnamed function created");
	mu_assert_null(unnamed->name, "unnamed function has NULL name");
	mu_assert_true(rz_analysis_function_set_type_str(analysis, unnamed, "int anon_sig(int x);"),
		"NULL function name signature succeeds");
	mu_assert_notnull(unnamed->ret_type, "unnamed ret type set");
	mu_assert_eq(rz_pvector_len(&unnamed->vars), 1, "unnamed has one typed argument");
	unnamed->name = rz_str_dup("unnamed_tmp");
	rz_analysis_function_free(unnamed);

	// Duplicate callable key created during signature parse must not leak saved_callable
	rz_type_func_delete(analysis->typedb, "dup_cb");
	RzCallable *orig_dup_cb = rz_type_func_new(analysis->typedb, "dup_cb",
		rz_type_identifier_of_base_type_str(analysis->typedb, "uint32_t"));
	mu_assert_notnull(orig_dup_cb, "orig dup_cb callable created");
	mu_assert_true(rz_type_func_save(analysis->typedb, orig_dup_cb), "orig dup_cb saved in typedb");
	RzAnalysisFunction *sym_dup = rz_analysis_create_function(analysis, "sym.dup_cb", 0x600, RZ_ANALYSIS_FCN_TYPE_NULL);
	mu_assert_notnull(sym_dup, "sym.dup_cb function created");
	mu_assert_true(rz_analysis_function_set_type_str(analysis, sym_dup, "int other_fn(int (*dup_cb)(int a));"),
		"duplicate callable key during signature parse succeeds without leak");
	RzCallable *after_dup_cb = rz_type_func_get(analysis->typedb, "dup_cb");
	mu_assert_notnull(after_dup_cb, "dup_cb callable exists after parse");
	mu_assert_notnull(after_dup_cb->ret, "dup_cb ret type set");
	mu_assert_streq(after_dup_cb->ret->identifier.name, "int",
		"dup_cb entry came from parsed parameter declarator");

	// Trailing dot (empty suffix) must not detach or delete any callable
	RzAnalysisFunction *trailing_dot = rz_analysis_create_function(analysis, "trailing.", 0x700, RZ_ANALYSIS_FCN_TYPE_NULL);
	mu_assert_notnull(trailing_dot, "trailing dot function created");
	mu_assert_true(rz_analysis_function_set_type_str(analysis, trailing_dot, "int trailing_sig(int x);"),
		"trailing dot function signature succeeds");
	mu_assert_notnull(trailing_dot->ret_type, "trailing dot ret type set");

	// Pre-existing NULL-valued entry under dotted suffix is skipped safely
	mu_assert_true(ht_sp_insert(analysis->typedb->callables, "nullval", NULL),
		"insert NULL-valued callable placeholder");
	RzAnalysisFunction *sym_nullval = rz_analysis_create_function(analysis, "sym.nullval", 0x800, RZ_ANALYSIS_FCN_TYPE_NULL);
	mu_assert_notnull(sym_nullval, "sym.nullval function created");
	mu_assert_true(rz_analysis_function_set_type_str(analysis, sym_nullval, "int nullval_sig(int x);"),
		"dotted function with NULL-valued suffix entry succeeds");
	ht_sp_delete(analysis->typedb->callables, "nullval");

	rz_analysis_free(analysis);
	mu_end;
}

bool test_noreturn_functions_list() {
	RzAnalysis *analysis = rz_analysis_new(NULL);

	rz_analysis_noreturn_add(analysis, NULL, 0x800800);

	RzList *noret = rz_analysis_noreturn_functions(analysis);
	mu_assert_eq(rz_list_length(noret), 1, "Num functions");
	mu_assert_streq(rz_list_first_val(noret), "0x800800", "Addr");
	rz_list_free(noret);

	rz_analysis_noreturn_drop(analysis, "0x800800");
	rz_analysis_noreturn_add(analysis, NULL, 0xdeadbeeff000bad1);

	noret = rz_analysis_noreturn_functions(analysis);
	mu_assert_eq(rz_list_length(noret), 1, "Num functions");
	mu_assert_streq(rz_list_first_val(noret), "0xdeadbeeff000bad1", "Long addr");
	rz_list_free(noret);

	rz_analysis_noreturn_drop(analysis, "0xdeadbeeff000bad1");
	rz_analysis_noreturn_add(analysis, "foobar", UT64_MAX);

	noret = rz_analysis_noreturn_functions(analysis);
	mu_assert_eq(rz_list_length(noret), 1, "Num functions");
	mu_assert_streq(rz_list_first_val(noret), "foobar", "Name");
	rz_list_free(noret);

	rz_analysis_noreturn_drop(analysis, "foobar");

	noret = rz_analysis_noreturn_functions(analysis);
	mu_assert_eq(rz_list_length(noret), 0, "Num functions");
	rz_list_free(noret);

	rz_analysis_free(analysis);
	mu_end;
}

bool test_analysis_function_rename() {
	RzAnalysis *analysis = rz_analysis_new(NULL);

	// we know b does not exist, rename a to b
	RzAnalysisFunction *a = rz_analysis_create_function(analysis, "a", 0xcafe, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_true(rz_analysis_function_rename(a, "b"), "rename a to b");
	mu_assert_streq(a->name, "b", "rename a to b failed");

	// we know b does exist, so rename must fail
	RzAnalysisFunction *c = rz_analysis_create_function(analysis, "c", 0xbbbb, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_false(rz_analysis_function_rename(c, "b"), "rename c to b"); // try renaming
	mu_assert_streq(c->name, "c", "c rename succeded"); // whether it actually failed

	rz_analysis_free(analysis);

	mu_end;
}

bool test_analysis_function_force_rename() {
	RzAnalysis *analysis = rz_analysis_new(NULL);

	RzAnalysisFunction *a = rz_analysis_create_function(analysis, "a", 0xcafe, RZ_ANALYSIS_FCN_TYPE_FCN);
	rz_analysis_create_function(analysis, "b", 0xbabe, RZ_ANALYSIS_FCN_TYPE_FCN);

	// rename a to b, but b already exists, so we force rename
	const char *expected_name = "b_cafe";
	const char *new_name = rz_analysis_function_force_rename(a, "b");
	mu_assert_notnull(new_name, "function force rename");
	mu_assert_streq(new_name, expected_name, "incorrect force rename result");
	mu_assert_streq(a->name, expected_name, "incorrenct force rename");

	rz_analysis_free(analysis);

	mu_end;
}

bool test_rz_analysis_function_set_cc() {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_use(analysis, "x86");
	rz_analysis_set_bits(analysis, 32);

	rz_analysis_cc_set(analysis, "eax testcc(ecx, edx, stack)");
	mu_assert_true(rz_analysis_cc_exist(analysis, "testcc"), "testcc should exist");

	RzAnalysisFunction *fcn = rz_analysis_create_function(analysis, "testfunc", 0x100, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "function should be created");

	bool ret = rz_analysis_function_set_cc(analysis, fcn, "testcc");
	mu_assert_true(ret, "setting valid cc should succeed");
	mu_assert_streq(fcn->cc, "testcc", "cc should be set to testcc");

	ret = rz_analysis_function_set_cc(analysis, fcn, "nonexistent");
	mu_assert_false(ret, "setting invalid cc should fail");
	mu_assert_streq(fcn->cc, "testcc", "cc should remain unchanged after failed set");

	ret = rz_analysis_function_set_cc(analysis, fcn, NULL);
	mu_assert_true(ret, "setting NULL cc should succeed");
	mu_assert_null(fcn->cc, "cc should be NULL after clearing");

	ret = rz_analysis_function_set_cc(analysis, fcn, "testcc");
	mu_assert_true(ret, "setting cc back to testcc should succeed");
	ret = rz_analysis_function_set_cc(analysis, fcn, "");
	mu_assert_true(ret, "setting empty string cc should succeed");
	mu_assert_null(fcn->cc, "cc should be NULL after setting empty string");

	ret = rz_analysis_function_set_cc(analysis, fcn, "testcc");
	mu_assert_true(ret, "setting cc to testcc should succeed");
	ret = rz_analysis_function_set_cc(analysis, fcn, "testcc");
	mu_assert_true(ret, "setting same cc again should succeed");
	mu_assert_streq(fcn->cc, "testcc", "cc should still be testcc");

	rz_analysis_cc_set(analysis, "eax anothercc(edx, stack)");
	mu_assert_true(rz_analysis_cc_exist(analysis, "anothercc"), "anothercc should exist");
	ret = rz_analysis_function_set_cc(analysis, fcn, "anothercc");
	mu_assert_true(ret, "setting cc to anothercc should succeed");
	mu_assert_streq(fcn->cc, "anothercc", "cc should be set to anothercc");

	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_analysis_function_get_ret_var() {
	RzAnalysis *analysis = rz_analysis_new(NULL);

	rz_analysis_use(analysis, "x86");
	rz_analysis_set_bits(analysis, 32);

	// x86 standard cases
	rz_analysis_cc_set(analysis, "eax test_reg()");
	rz_analysis_cc_set(analysis, "stack+8 test_stack()");
	rz_analysis_cc_set(analysis, "eax,edx,stack+8 test_comp()");

	// ARM64
	rz_analysis_cc_set(analysis, "x0 test_arm64()");

	// fcn Return multiple locations
	rz_analysis_cc_set(analysis, "eax,ebx test_mul_reg()");
	rz_analysis_cc_set(analysis, "stack+8,stack+16 test_mul_stack()");

	// Register pairs
	rz_analysis_cc_set(analysis, "d2,d3 test_tricore()");

	RzAnalysisFunction *fcn = rz_analysis_create_function(analysis, "testfunc", 0x100, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "function should be created");

	bool cc_set1 = rz_analysis_function_set_cc(analysis, fcn, "test_reg");
	mu_assert_true(cc_set1, "failed to set test_reg cc");
	RzAnalysisVar *var_reg_ret = rz_analysis_function_get_ret_var(fcn);
	mu_assert_notnull(var_reg_ret, "should get ret var for reg cc");
	mu_assert_eq(var_reg_ret->storage.type, RZ_ANALYSIS_VAR_STORAGE_REG, "storage type should be REG");
	mu_assert_streq(var_reg_ret->storage.reg, "eax", "reg should be eax");
	rz_analysis_var_free(var_reg_ret);

	bool cc_set2 = rz_analysis_function_set_cc(analysis, fcn, "test_stack");
	mu_assert_true(cc_set2, "failed to set test_stack cc");
	RzAnalysisVar *var_stack = rz_analysis_function_get_ret_var(fcn);
	mu_assert_notnull(var_stack, "should get ret var for stack cc");
	mu_assert_eq(var_stack->storage.type, RZ_ANALYSIS_VAR_STORAGE_STACK, "storage type should be STACK");
	mu_assert_eq(var_stack->storage.stack_off, 8, "stack offset should be 8");
	rz_analysis_var_free(var_stack);

	bool cc_set3 = rz_analysis_function_set_cc(analysis, fcn, "test_comp");
	mu_assert_true(cc_set3, "failed to set test_comp cc");
	RzAnalysisVar *var_comp = rz_analysis_function_get_ret_var(fcn);
	mu_assert_notnull(var_comp, "should get ret var for composite cc");
	mu_assert_eq(var_comp->storage.type, RZ_ANALYSIS_VAR_STORAGE_COMPOSITE, "storage type should be COMPOSITE");
	mu_assert_eq((int)rz_vector_len(var_comp->storage.composite), 3, "composite should have 3 pieces");

	RzAnalysisVarStoragePiece *p0 = (RzAnalysisVarStoragePiece *)rz_vector_index_ptr(var_comp->storage.composite, 0);
	mu_assert_eq(p0->storage->type, RZ_ANALYSIS_VAR_STORAGE_REG, "piece 0 storage should be REG");
	mu_assert_streq(p0->storage->reg, "eax", "piece 0 reg should be eax");

	RzAnalysisVarStoragePiece *p1 = (RzAnalysisVarStoragePiece *)rz_vector_index_ptr(var_comp->storage.composite, 1);
	mu_assert_eq(p1->storage->type, RZ_ANALYSIS_VAR_STORAGE_REG, "piece 1 storage should be REG");
	mu_assert_streq(p1->storage->reg, "edx", "piece 1 reg should be edx");

	RzAnalysisVarStoragePiece *p2 = (RzAnalysisVarStoragePiece *)rz_vector_index_ptr(var_comp->storage.composite, 2);
	mu_assert_eq(p2->storage->type, RZ_ANALYSIS_VAR_STORAGE_STACK, "piece 2 storage should be STACK");
	mu_assert_eq(p2->storage->stack_off, 8, "piece 2 stack offset should be 8");
	rz_analysis_var_free(var_comp);

	bool cc_set4 = rz_analysis_function_set_cc(analysis, fcn, "test_arm64");
	mu_assert_true(cc_set4, "failed to set test_arm64 cc");
	RzAnalysisVar *var_arm64 = rz_analysis_function_get_ret_var(fcn);
	mu_assert_notnull(var_arm64, "should get ret var for arm64 cc");
	mu_assert_streq(var_arm64->storage.reg, "x0", "reg should be x0");
	rz_analysis_var_free(var_arm64);

	bool cc_set5 = rz_analysis_function_set_cc(analysis, fcn, "test_mul_reg");
	mu_assert_true(cc_set5, "failed to set test_mul_reg cc");
	RzAnalysisVar *var_mul_reg = rz_analysis_function_get_ret_var(fcn);
	mu_assert_notnull(var_mul_reg, "should get ret var for mul reg cc");
	mu_assert_eq(var_mul_reg->storage.type, RZ_ANALYSIS_VAR_STORAGE_COMPOSITE, "storage type should be COMPOSITE");
	mu_assert_eq((int)rz_vector_len(var_mul_reg->storage.composite), 2, "reg should have 2 pieces");

	RzAnalysisVarStoragePiece *p_r0 = (RzAnalysisVarStoragePiece *)rz_vector_index_ptr(var_mul_reg->storage.composite, 0);
	mu_assert_streq(p_r0->storage->reg, "eax", "piece 0 should be eax");
	mu_assert_eq(p_r0->offset_in_bits, 0, "piece 0 offset should be 0");

	RzAnalysisVarStoragePiece *p_r1 = (RzAnalysisVarStoragePiece *)rz_vector_index_ptr(var_mul_reg->storage.composite, 1);
	mu_assert_streq(p_r1->storage->reg, "ebx", "piece 1 should be ebx");
	mu_assert_eq(p_r1->offset_in_bits, 32, "piece 1 offset should be 32"); // Assuming 32-bit fallback
	rz_analysis_var_free(var_mul_reg);

	bool cc_set6 = rz_analysis_function_set_cc(analysis, fcn, "test_mul_stack");
	mu_assert_true(cc_set6, "failed to set test_mul_stack cc");
	RzAnalysisVar *var_mul_stack = rz_analysis_function_get_ret_var(fcn);
	mu_assert_notnull(var_mul_stack, "should get ret var for stack cc");
	mu_assert_eq((int)rz_vector_len(var_mul_stack->storage.composite), 2, "stack should have 2 pieces");

	RzAnalysisVarStoragePiece *p_mul_s0 = (RzAnalysisVarStoragePiece *)rz_vector_index_ptr(var_mul_stack->storage.composite, 0);
	mu_assert_eq(p_mul_s0->storage->stack_off, 8, "stack piece 0 offset 8");

	RzAnalysisVarStoragePiece *p_mul_s1 = (RzAnalysisVarStoragePiece *)rz_vector_index_ptr(var_mul_stack->storage.composite, 1);
	mu_assert_eq(p_mul_s1->storage->stack_off, 16, "stack piece 1 offset 16");
	rz_analysis_var_free(var_mul_stack);

	bool cc_set7 = rz_analysis_function_set_cc(analysis, fcn, "test_tricore");
	mu_assert_true(cc_set7, "failed to set test_tricore cc");
	RzAnalysisVar *var_tricore = rz_analysis_function_get_ret_var(fcn);
	mu_assert_notnull(var_tricore, "should get ret var for tricore cc");
	mu_assert_eq(var_tricore->storage.type, RZ_ANALYSIS_VAR_STORAGE_COMPOSITE, "storage type should be COMPOSITE");

	RzAnalysisVarStoragePiece *p_tri0 = (RzAnalysisVarStoragePiece *)rz_vector_index_ptr(var_tricore->storage.composite, 0);
	mu_assert_streq(p_tri0->storage->reg, "d2", "tricore piece 0 should be d2");

	RzAnalysisVarStoragePiece *p_tri1 = (RzAnalysisVarStoragePiece *)rz_vector_index_ptr(var_tricore->storage.composite, 1);
	mu_assert_streq(p_tri1->storage->reg, "d3", "tricore piece 1 should be d3");
	rz_analysis_var_free(var_tricore);

	rz_analysis_function_set_cc(analysis, fcn, NULL);
	RzAnalysisVar *var_null = rz_analysis_function_get_ret_var(fcn);
	mu_assert_null(var_null, "should safely return NULL when CC is not set");

	rz_analysis_free(analysis);
	mu_end;
}

static bool run_delta_jmptbl_case(st32 e0, st32 e1, st32 e2, bool expect_switch) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x200", RZ_PERM_RWX, 0x1000);
	mu_assert_notnull(cf, "open malloc://0x200");
	rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, 0x1000, 0x200);
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	core->analysis->opt.jmptbl = true;

	ut8 img[0x200];
	memset(img, 0x90, sizeof(img));
	// 0x1000: cmp ecx, 2; ja 0x101c
	// 0x1005: lea rax, [rip + 0x34]  -> 0x1040
	// 0x100c: lea rdx, [rax + rcx*4]
	// 0x1010: movsxd rdx, dword [rdx]
	// 0x1013: add rdx, rax
	// 0x1016: jmp rdx
	// 0x101c: ret
	const ut8 code[] = {
		0x83, 0xf9, 0x02,
		0x77, 0x17,
		0x48, 0x8d, 0x05, 0x34, 0x00, 0x00, 0x00,
		0x48, 0x8d, 0x14, 0x88,
		0x48, 0x63, 0x12,
		0x48, 0x01, 0xc2,
		0xff, 0xe2
	};
	memcpy(img, code, sizeof(code));
	img[0x1c] = 0xc3;
	rz_write_at_le32(img, (ut32)e0, 0x40);
	rz_write_at_le32(img, (ut32)e1, 0x44);
	rz_write_at_le32(img, (ut32)e2, 0x48);
	img[0x80] = 0xc3;
	img[0x84] = 0xc3;
	img[0x88] = 0xc3;
	mu_assert_true(rz_io_write_at(core->io, 0x1000, img, sizeof(img)),
		"write synthetic switch");

	RzAnalysisFunction *fcn = rz_analysis_create_function(
		core->analysis, "fcn_delta", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "create function");
	rz_analysis_fcn(core->analysis, fcn, 0x1000, sizeof(img), RZ_ANALYSIS_XREF_TYPE_NULL);

	RzAnalysisBlock *dispatch = rz_analysis_get_block_at(core->analysis, 0x1005);
	mu_assert_notnull(dispatch, "dispatch block exists");
	if (expect_switch) {
		mu_assert_notnull(dispatch->switch_op,
			"valid 3-entry delta table creates switch_op");
		mu_assert_eq(rz_pvector_len(dispatch->switch_op->cases), 3,
			"expected 3 switch cases");
	} else {
		mu_assert_null(dispatch->switch_op, "corrupt entry must reject delta table");
	}

	rz_core_free(core);
	return true;
}

bool test_delta_jmptbl_validates_all_entries(void) {
	mu_assert_true(run_delta_jmptbl_case(0x40, 0x44, 0x48, true), "valid delta table");
	mu_assert_true(run_delta_jmptbl_case(0x40, 0x70000000, 0x48, false),
		"invalid entry 1 rejected");
	mu_assert_true(run_delta_jmptbl_case(0x40, 0x44, 0x70000000, false),
		"invalid entry 2 rejected");
	mu_end;
}

static bool test_jmptbl_read_at(RzAnalysis *analysis, ut64 addr, ut8 *buf, int len) {
	if (!buf || len <= 0) {
		return false;
	}
	memset(buf, 4, len);
	return true;
}

static RzBinSection *test_jmptbl_get_vsect_at(RzBin *bin, ut64 vaddr) {
	return NULL;
}

bool test_rz_analysis_delta_jmptbl_bounds(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "rz_analysis_new");
	analysis->intr = rz_interrupt_new();
	mu_assert_notnull(analysis->intr, "rz_interrupt_new");
	rz_analysis_use(analysis, "x86");
	rz_analysis_set_bits(analysis, 64);
	analysis->cb.read_at = test_jmptbl_read_at;
	analysis->binb.get_vsect_at = test_jmptbl_get_vsect_at;
	RzIO *io = rz_io_new();
	mu_assert_notnull(io, "rz_io_new");
	io->va = true;
	mu_assert_notnull(rz_io_open_at(io, "malloc://64", RZ_PERM_RX, 0, 0, NULL), "open malloc");
	rz_io_bind(io, &analysis->iob);

	RzAnalysisFunction *fcn = rz_analysis_create_function(analysis, "testfunc", 0x100, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "rz_analysis_create_function");

	RzAnalysisJmpTableParams params = { 0 };
	mu_assert_false(rz_analysis_get_delta_jmptbl_info(analysis, fcn, 0x80000000ULL, 0, &params),
		"rejects >= 2 GiB search window");
	mu_assert_false(rz_analysis_get_delta_jmptbl_info(analysis, fcn, 0x10000000ULL, 0, &params),
		"rejects 256 MiB search window");
	mu_assert_false(rz_analysis_get_delta_jmptbl_info(analysis, fcn, 0x10, 0x20, &params),
		"rejects inverted lea/jmp addresses");
	mu_assert_false(rz_analysis_get_delta_jmptbl_info(analysis, fcn, 0x10, 0x10, &params),
		"rejects zero-size search window");
	mu_assert_false(rz_analysis_get_delta_jmptbl_info(analysis, fcn, 0x1020, 0x1000, &params),
		"rejects unmapped delta search range");

	RzAnalysisBlock *prev_bb = rz_analysis_create_block(analysis, 0x0, 16);
	RzAnalysisBlock *block = rz_analysis_create_block(analysis, 0x20, 4);
	mu_assert_notnull(prev_bb, "prev_bb");
	mu_assert_notnull(block, "block");
	rz_analysis_function_add_block(fcn, prev_bb);
	rz_analysis_function_add_block(fcn, block);
	rz_analysis_block_unref(prev_bb);
	rz_analysis_block_unref(block);
	prev_bb->jump = 0x20;
	prev_bb->fail = 0x30;
	rz_analysis_hint_set_val(analysis, 0x20, 4);
	memset(&params, 0, sizeof(params));
	mu_assert_true(rz_analysis_get_jmptbl_info(analysis, fcn, block, 0x20, &params),
		"hinted jmptbl_info succeeds");
	mu_assert_eq(params.table_count, 4, "hinted table count");
	mu_assert_eq(params.default_case, 0x30, "default case from predecessor fail");

	RzAnalysisFunction *unmapped_fcn = rz_analysis_create_function(analysis, "unmappedfunc", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(unmapped_fcn, "unmapped_fcn");
	RzAnalysisBlock *unmapped_prev = rz_analysis_create_block(analysis, 0x1000, 16);
	RzAnalysisBlock *unmapped_bb = rz_analysis_create_block(analysis, 0x1020, 4);
	mu_assert_notnull(unmapped_prev, "unmapped_prev");
	mu_assert_notnull(unmapped_bb, "unmapped_bb");
	rz_analysis_function_add_block(unmapped_fcn, unmapped_prev);
	rz_analysis_function_add_block(unmapped_fcn, unmapped_bb);
	rz_analysis_block_unref(unmapped_prev);
	rz_analysis_block_unref(unmapped_bb);
	unmapped_prev->jump = 0x1020;
	unmapped_prev->fail = 0x1030;
	memset(&params, 0, sizeof(params));
	mu_assert_false(rz_analysis_get_jmptbl_info(analysis, unmapped_fcn, unmapped_bb, 0x1020, &params),
		"unhinted jmptbl_info rejects unreadable predecessor block");

	RzAnalysisFunction *empty_fcn = rz_analysis_create_function(analysis, "emptyfunc", 0x10, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(empty_fcn, "empty_fcn");
	RzAnalysisBlock *empty_prev = rz_analysis_create_block(analysis, 0x10, 0);
	RzAnalysisBlock *empty_bb = rz_analysis_create_block(analysis, 0x18, 4);
	mu_assert_notnull(empty_prev, "empty_prev");
	mu_assert_notnull(empty_bb, "empty_bb");
	rz_analysis_function_add_block(empty_fcn, empty_prev);
	rz_analysis_function_add_block(empty_fcn, empty_bb);
	rz_analysis_block_unref(empty_prev);
	rz_analysis_block_unref(empty_bb);
	empty_prev->jump = 0x18;
	empty_prev->fail = 0x1c;
	memset(&params, 0, sizeof(params));
	mu_assert_false(rz_analysis_get_jmptbl_info(analysis, empty_fcn, empty_bb, 0x18, &params),
		"unhinted jmptbl_info rejects zero-size predecessor block");

	RzIODesc *guard_desc = rz_io_open_nomap(io, "malloc://64", RZ_PERM_R, 0);
	mu_assert_notnull(guard_desc, "open guard desc");
	mu_assert_notnull(rz_io_map_add(io, guard_desc->fd, 0, 0, 0x40, 64), "map non-readable guard");
	ut8 jmptbl_entries[8];
	rz_write_le32(jmptbl_entries, 0x10);
	rz_write_le32(jmptbl_entries + 4, 0x14);
	mu_assert_true(rz_io_write_at(io, 0x38, jmptbl_entries, sizeof(jmptbl_entries)), "write jmptbl entries");

	RzVector tasks;
	rz_vector_init(&tasks, sizeof(RzAnalysisTaskItem), NULL, NULL);
	analysis->opt.jmptbl_maxcount = 512;
	analysis->opt.jmpabove = true;
	memset(&params, 0, sizeof(params));
	params.jmp_address = 0x20;
	params.jmptbl_loc = 0x38;
	params.jmptbl_off = 0x38;
	params.entry_size = 4;
	params.table_count = 0;
	params.tasks = &tasks;
	mu_assert_true(rz_analysis_walkthrough_jmptbl(analysis, fcn, block, &params),
		"walkthrough_jmptbl clamps speculative read before non-readable guard map");
	mu_assert_eq(params.table_count, 2, "table_count clamped to readable prefix");
	mu_assert_eq(rz_vector_len(&tasks), 2, "both jump table targets queued");

	params.jmptbl_loc = 0x3e;
	params.table_count = 0;
	mu_assert_false(rz_analysis_walkthrough_jmptbl(analysis, fcn, block, &params),
		"walkthrough_jmptbl rejects partial entry shorter than entry_size");

	params.jmptbl_loc = 0x38;
	params.casetbl_loc = 0x10;
	params.entry_size = 0;
	params.table_count = 2;
	mu_assert_false(rz_analysis_walkthrough_jmptbl(analysis, fcn, block, &params),
		"walkthrough_jmptbl rejects zero entry_size");
	mu_assert_false(rz_analysis_walkthrough_casetbl(analysis, fcn, block, &params),
		"walkthrough_casetbl rejects zero entry_size");

	RzIONReadAt saved_nread_at = analysis->iob.nread_at;
	RzIOReadAt saved_read_at = analysis->iob.read_at;
	analysis->iob.nread_at = NULL;
	rz_vector_clear(&tasks);
	params.jmptbl_loc = 0x38;
	params.jmptbl_off = 0x38;
	params.entry_size = 4;
	params.table_count = 2;
	mu_assert_true(rz_analysis_walkthrough_jmptbl(analysis, fcn, block, &params),
		"walkthrough_jmptbl falls back to read_at when nread_at is NULL");
	mu_assert_eq(rz_vector_len(&tasks), 2, "read_at fallback queues jump table targets");
	params.jmptbl_loc = 0x1000;
	mu_assert_false(rz_analysis_walkthrough_jmptbl(analysis, fcn, block, &params),
		"walkthrough_jmptbl read_at fallback rejects unmapped table");
	analysis->iob.read_at = NULL;
	params.jmptbl_loc = 0x38;
	mu_assert_false(rz_analysis_walkthrough_jmptbl(analysis, fcn, block, &params),
		"walkthrough_jmptbl rejects when both nread_at and read_at are NULL");
	analysis->iob.nread_at = saved_nread_at;
	analysis->iob.read_at = saved_read_at;
	rz_vector_fini(&tasks);

	params.jmptbl_loc = 0x1000;
	params.casetbl_loc = 0x1010;
	params.entry_size = 4;
	params.table_count = 2;
	params.tasks = NULL;
	mu_assert_false(rz_analysis_walkthrough_jmptbl(analysis, fcn, block, &params),
		"walkthrough_jmptbl rejects unmapped table");

	// Populate valid CMP+CJMP bytes at 0x0 and verify both functions succeed before raising interrupt.
	const ut8 delta_cmp[] = { 0x83, 0xff, 0x03, 0x77, 0x2b }; // cmp edi, 3; ja 0x30
	mu_assert_true(rz_io_write_at(io, 0x0, delta_cmp, sizeof(delta_cmp)), "write delta cmp+cjmp");
	rz_vector_init(&tasks, sizeof(RzAnalysisTaskItem), NULL, NULL);
	params.tasks = &tasks;
	params.jmptbl_loc = 0x0;
	params.casetbl_loc = 0x10;
	params.table_count = 2;
	mu_assert_true(rz_analysis_get_delta_jmptbl_info(analysis, fcn, 0x20, 0x0, &params),
		"delta_jmptbl_info succeeds before interrupt");

	rz_interrupt_raise(analysis->intr);
	int loop_iters = 0;
	int fini_hits = 0;
	for (int k = 0; k < 4; k++) {
		RZ_CHECK_INTERRUPT(analysis->intr, fini_hits++, break);
		loop_iters++;
	}
	mu_assert_eq(loop_iters, 0, "RZ_CHECK_INTERRUPT allows break targeting enclosing loop");
	mu_assert_eq(fini_hits, 1, "RZ_CHECK_INTERRUPT executes fini_code before break");
	for (int k = 0; k < 3; k++) {
		RZ_CHECK_INTERRUPT(analysis->intr, fini_hits++, continue);
		loop_iters++;
	}
	mu_assert_eq(loop_iters, 0, "RZ_CHECK_INTERRUPT allows continue targeting enclosing loop");
	mu_assert_eq(fini_hits, 4, "RZ_CHECK_INTERRUPT executes fini_code before continue");
	mu_assert_false(rz_analysis_walkthrough_casetbl(analysis, fcn, block, &params),
		"walkthrough_casetbl stops when breaked");
	mu_assert_false(rz_analysis_walkthrough_jmptbl(analysis, fcn, block, &params),
		"walkthrough_jmptbl stops when breaked");
	mu_assert_false(rz_analysis_get_delta_jmptbl_info(analysis, fcn, 0x20, 0x0, &params),
		"delta_jmptbl_info aborts when breaked");
	mu_assert_false(rz_analysis_walkthrough_arm_jmptbl_style(analysis, fcn, block, &params),
		"walkthrough_arm_jmptbl_style stops when breaked");
	mu_assert_false(rz_analysis_walkthrough_arm_thumb1_case_uqi_table(analysis, fcn, block, &params),
		"walkthrough_arm_thumb1_case_uqi_table stops when breaked");
	rz_vector_fini(&tasks);
	rz_interrupt_break_clear(analysis->intr);
	rz_interrupt_free(analysis->intr);
	analysis->intr = NULL;

	rz_analysis_free(analysis);
	rz_io_free(io);
	mu_end;
}

bool test_rz_analysis_rebase() {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_use(analysis, "x86");
	rz_analysis_set_bits(analysis, 64);

	RzAnalysisFunction *f1 = rz_analysis_create_function(analysis, "f1", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *f2 = rz_analysis_create_function(analysis, "f2", 0x1100, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(f1, "create f1");
	mu_assert_notnull(f2, "create f2");

	// Label and function-relative variable access on f1
	mu_assert_true(rz_analysis_function_set_label(f1, "lbl1", 0x1010), "set label");
	RzAnalysisVarStorage stor = { .type = RZ_ANALYSIS_VAR_STORAGE_STACK, .stack_off = -8 };
	RzAnalysisVar *var = rz_analysis_function_set_var(f1, &stor, NULL, 8, "v1");
	mu_assert_notnull(var, "set var");
	rz_analysis_var_set_access(var, "rbp", 0x1008, RZ_ANALYSIS_VAR_ACCESS_TYPE_READ, -8);

	// Overlapping basic blocks + switch_op
	RzAnalysisBlock *b1 = rz_analysis_create_block(analysis, 0x1000, 0x20);
	RzAnalysisBlock *b2 = rz_analysis_create_block(analysis, 0x1100, 0x20);
	b1->jump = 0x1100;
	b1->fail = 0x1020;
	b1->switch_op = rz_analysis_switch_op_new(0x1004, 0, 1, 0);
	rz_analysis_switch_op_add_case(b1->switch_op, 0x1008, 0, 0x1100);
	rz_analysis_function_add_block(f1, b1);
	rz_analysis_function_add_block(f2, b2);
	rz_analysis_block_unref(b1);
	rz_analysis_block_unref(b2);

	RzPVector *fcns = rz_pvector_new(NULL);
	rz_pvector_push(fcns, f1);
	rz_pvector_push(fcns, f2);
	RzPVector *bbs = rz_pvector_new(NULL);
	rz_pvector_push(bbs, b1);
	rz_pvector_push(bbs, b2);

	// Zero diff is a no-op
	mu_assert_true(rz_analysis_functions_rebase(analysis, fcns, 0), "zero diff functions rebase");
	mu_assert_true(rz_analysis_blocks_rebase(analysis, bbs, 0), "zero diff blocks rebase");
	mu_assert_eq(f1->addr, 0x1000, "zero diff f1");

	// Rebase by +0x100 (f1 moves onto f2's old address)
	mu_assert_true(rz_analysis_functions_rebase(analysis, fcns, 0x100), "functions rebase");
	mu_assert_true(rz_analysis_blocks_rebase(analysis, bbs, 0x100), "blocks rebase");

	mu_assert_eq(f1->addr, 0x1100, "rebased f1 addr");
	mu_assert_eq(f2->addr, 0x1200, "rebased f2 addr");
	mu_assert_ptreq(rz_analysis_get_function_at(analysis, 0x1100), f1, "lookup rebased f1");
	mu_assert_ptreq(rz_analysis_get_function_at(analysis, 0x1200), f2, "lookup rebased f2");
	mu_assert_null(rz_analysis_get_function_at(analysis, 0x1000), "old f1 addr gone");
	mu_assert_eq(rz_analysis_function_get_label(f1, "lbl1"), 0x1110, "rebased label addr");
	mu_assert_streq(rz_analysis_function_get_label_at(f1, 0x1110), "lbl1", "rebased label lookup");

	// Function-relative var access must stay at offset +8 (now inst addr 0x1108)
	RzPVector *used = rz_analysis_function_get_vars_used_at(f1, 0x1108);
	mu_assert_notnull(used, "var access at rebased inst addr");
	mu_assert_eq((int)rz_pvector_len(used), 1, "one var at 0x1108");
	mu_assert_ptreq(rz_pvector_at(used, 0), var, "same var at 0x1108");

	// Blocks and switch_op rebased cleanly
	mu_assert_ptreq(rz_analysis_get_block_at(analysis, 0x1100), b1, "lookup rebased b1");
	mu_assert_ptreq(rz_analysis_get_block_at(analysis, 0x1200), b2, "lookup rebased b2");
	mu_assert_eq(b1->jump, 0x1200, "rebased b1->jump");
	mu_assert_eq(b1->fail, 0x1120, "rebased b1->fail");
	mu_assert_eq(b1->switch_op->addr, 0x1104, "rebased switch_op->addr");
	RzAnalysisCaseOp *cop = rz_pvector_at(b1->switch_op->cases, 0);
	mu_assert_eq(cop->addr, 0x1108, "rebased case addr");
	mu_assert_eq(cop->jump, 0x1200, "rebased case jump");

	rz_pvector_free(bbs);
	rz_pvector_free(fcns);
	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_analysis_functions_rebase_collision_and_dups() {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_use(analysis, "x86");
	rz_analysis_set_bits(analysis, 64);

	RzAnalysisFunction *f1 = rz_analysis_create_function(analysis, "f1", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *f2 = rz_analysis_create_function(analysis, "f2", 0x1100, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *f3 = rz_analysis_create_function(analysis, "f3", 0x1200, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(f1, "create f1");
	mu_assert_notnull(f2, "create f2");
	mu_assert_notnull(f3, "create f3");
	mu_assert_true(rz_analysis_function_set_label(f1, "lbl1", 0x1010), "set label");

	RzPVector *fcns = rz_pvector_new(NULL);
	rz_pvector_push(fcns, NULL);
	rz_pvector_push(fcns, f1);
	rz_pvector_push(fcns, f1);
	rz_pvector_push(fcns, f2);

	// Rebase by +0x100 collides f2 onto non-rebased f3 at 0x1200
	mu_assert_false(rz_analysis_functions_rebase(analysis, fcns, 0x100), "collision with non-rebased function fails");
	mu_assert_eq(f1->addr, 0x1000, "f1 addr unchanged on collision");
	mu_assert_eq(f2->addr, 0x1100, "f2 addr unchanged on collision");
	mu_assert_eq(f3->addr, 0x1200, "f3 addr unchanged on collision");
	mu_assert_ptreq(rz_analysis_get_function_at(analysis, 0x1000), f1, "lookup f1 after collision");
	mu_assert_ptreq(rz_analysis_get_function_at(analysis, 0x1100), f2, "lookup f2 after collision");
	mu_assert_ptreq(rz_analysis_get_function_at(analysis, 0x1200), f3, "lookup f3 after collision");
	mu_assert_eq(rz_analysis_function_get_label(f1, "lbl1"), 0x1010, "label unchanged on collision");

	// Rebase landing on UT64_MAX fails without mutating functions
	mu_assert_false(rz_analysis_functions_rebase(analysis, fcns, UT64_MAX - 0x1000), "rebase to UT64_MAX fails");
	mu_assert_eq(f1->addr, 0x1000, "f1 addr unchanged after UT64_MAX rejection");

	// Reject a function owned by a different RzAnalysis instance
	RzAnalysis *other = rz_analysis_new(NULL);
	RzAnalysisFunction *foreign = rz_analysis_create_function(other, "foreign", 0x2000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(foreign, "create foreign function");
	RzPVector *bad = rz_pvector_new(NULL);
	rz_pvector_push(bad, foreign);
	mu_assert_false(rz_analysis_functions_rebase(analysis, bad, 0x100), "foreign function rejected");
	mu_assert_eq(foreign->addr, 0x2000, "foreign function unchanged");
	rz_pvector_free(bad);
	rz_analysis_free(other);

	// Non-colliding rebase deduplicates f1 so it shifts once
	mu_assert_true(rz_analysis_functions_rebase(analysis, fcns, 0x300), "deduplicated functions rebase succeeds");
	mu_assert_eq(f1->addr, 0x1300, "f1 shifted once");
	mu_assert_eq(f2->addr, 0x1400, "f2 shifted once");
	mu_assert_eq(f3->addr, 0x1200, "f3 untouched");
	mu_assert_ptreq(rz_analysis_get_function_at(analysis, 0x1300), f1, "lookup rebased f1");
	mu_assert_ptreq(rz_analysis_get_function_at(analysis, 0x1400), f2, "lookup rebased f2");
	mu_assert_ptreq(rz_analysis_get_function_at(analysis, 0x1200), f3, "lookup untouched f3");
	mu_assert_null(rz_analysis_get_function_at(analysis, 0x1000), "old f1 addr gone");
	mu_assert_null(rz_analysis_get_function_at(analysis, 0x1100), "old f2 addr gone");
	mu_assert_eq(rz_analysis_function_get_label(f1, "lbl1"), 0x1310, "rebased label addr");
	mu_assert_streq(rz_analysis_function_get_label_at(f1, 0x1310), "lbl1", "rebased label lookup");

	rz_pvector_free(fcns);
	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_core_file_reopen_empty_args() {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core created");
	mu_assert_true(rz_core_file_open_load(core, "malloc://64", 0, RZ_PERM_R, false), "open malloc://64");
	rz_config_set_integer(core->config, "bin.baddr", 0x400000);

	// Empty args string must not clobber bin.baddr to 0
	rz_core_file_reopen(core, "", 0, 2);
	mu_assert_eq(rz_config_get_integer(core->config, "bin.baddr"), 0x400000, "empty args preserves bin.baddr");

	// Explicit "0" sets bin.baddr to 0
	rz_core_file_reopen(core, "0", 0, 2);
	mu_assert_eq(rz_config_get_integer(core->config, "bin.baddr"), 0, "explicit 0 updates bin.baddr");

	rz_core_free(core);
	mu_end;
}

bool test_rz_analysis_get_fcn_in(void) {
#define FCN_ADDR_1 0x1000
#define FCN_ADDR_2 0x1010
#define FCN_BLK_SZ 0x20
#define EMPTY_ADDR 0x4000
	RzAnalysis *a = rz_analysis_new(NULL);
	mu_assert_notnull(a, "analysis created");

	mu_assert_null(rz_analysis_get_fcn_in(a, EMPTY_ADDR, 0), "empty address returns NULL");
	mu_assert_null(rz_analysis_get_fcn_in(a, EMPTY_ADDR, RZ_ANALYSIS_FCN_TYPE_ROOT), "empty ROOT returns NULL");

	RzAnalysisFunction *f1 = rz_analysis_create_function(a, "fcn1", FCN_ADDR_1, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *f2 = rz_analysis_create_function(a, "fcn2", FCN_ADDR_2, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(f1, "f1 created");
	mu_assert_notnull(f2, "f2 created");

	RzAnalysisBlock *shared = rz_analysis_create_block(a, FCN_ADDR_1, FCN_BLK_SZ);
	mu_assert_notnull(shared, "shared block created");
	rz_analysis_function_add_block(f1, shared);
	rz_analysis_function_add_block(f2, shared);
	rz_analysis_block_unref(shared);

	mu_assert_ptreq(rz_analysis_get_fcn_in(a, FCN_ADDR_1 + 4, 0), f1, "non-ROOT returns first containing fcn");
	mu_assert_ptreq(rz_analysis_get_fcn_in(a, FCN_ADDR_1, RZ_ANALYSIS_FCN_TYPE_ROOT), f1, "ROOT matches f1 entry");
	mu_assert_ptreq(rz_analysis_get_fcn_in(a, FCN_ADDR_2, RZ_ANALYSIS_FCN_TYPE_ROOT), f2, "ROOT matches f2 entry");
	mu_assert_null(rz_analysis_get_fcn_in(a, FCN_ADDR_1 + 4, RZ_ANALYSIS_FCN_TYPE_ROOT), "ROOT misses mid-block");

	rz_analysis_free(a);
#undef FCN_ADDR_1
#undef FCN_ADDR_2
#undef FCN_BLK_SZ
#undef EMPTY_ADDR
	mu_end;
}

#define NORET_IMG_BASE       0x1000
#define NORET_IMG_SIZE       0x400
#define NORET_NOP_BYTE       0x90
#define NORET_RET_BYTE       0xc3
#define NORET_JMP_REL32_OP   0xe9
#define NORET_CALL_REL32_OP  0xe8
#define NORET_REL32_INSN_SZ  5
#define NORET_JE_REL32_SZ    6
#define NORET_JMP_IND_SZ     6
#define NORET_CHAIN_LEN      20
#define NORET_CHAIN_STRIDE   0x10
#define NORET_CHAIN_BASE_OFF 0x200

static void write_rel32_insn(ut8 *img, size_t off, ut8 opcode, ut64 target) {
	img[off] = opcode;
	ut64 next_ip = NORET_IMG_BASE + off + NORET_REL32_INSN_SZ;
	rz_write_at_le32(img, (ut32)(st32)(target - next_ip), off + 1);
}

static void write_je_rel32(ut8 *img, size_t off, ut64 target) {
	img[off] = 0x0f;
	img[off + 1] = 0x84;
	ut64 next_ip = NORET_IMG_BASE + off + NORET_JE_REL32_SZ;
	rz_write_at_le32(img, (ut32)(st32)(target - next_ip), off + 2);
}

bool test_noreturn_recurse_cycles_and_wrappers(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x400", RZ_PERM_RWX, NORET_IMG_BASE);
	mu_assert_notnull(cf, "open malloc://0x400");
	rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, NORET_IMG_BASE, NORET_IMG_SIZE);
	rz_config_set_string(core->config, "asm.arch", "x86");
	rz_config_set_integer(core->config, "asm.bits", 64);
	rz_analysis_set_recursive_noreturn(core->analysis, true);

	ut8 img[NORET_IMG_SIZE];
	memset(img, NORET_NOP_BYTE, sizeof(img));

	// 0x1000 <-> 0x1010: 2-node mutual jump cycle
	write_rel32_insn(img, 0x00, NORET_JMP_REL32_OP, NORET_IMG_BASE + 0x10);
	write_rel32_insn(img, 0x10, NORET_JMP_REL32_OP, NORET_IMG_BASE + 0x00);

	// 0x1020: returning helper (ret)
	img[0x20] = NORET_RET_BYTE;

	// 0x1030: known noreturn target (int3)
	img[0x30] = 0xcc;
	rz_analysis_noreturn_add(core->analysis, NULL, NORET_IMG_BASE + 0x30);

	// 0x1040: multi-instruction wrapper calling helper then noreturn
	// push rbp; mov rbp, rsp; call 0x1020; mov edi, 1; call 0x1030
	const ut8 wrap_prolog[] = { 0x55, 0x48, 0x89, 0xe5 };
	memcpy(img + 0x40, wrap_prolog, sizeof(wrap_prolog));
	write_rel32_insn(img, 0x44, NORET_CALL_REL32_OP, NORET_IMG_BASE + 0x20);
	const ut8 mov_edi_1[] = { 0xbf, 0x01, 0x00, 0x00, 0x00 };
	memcpy(img + 0x49, mov_edi_1, sizeof(mov_edi_1));
	write_rel32_insn(img, 0x4e, NORET_CALL_REL32_OP, NORET_IMG_BASE + 0x30);

	// 0x1060: CET thunk: endbr64; jmp 0x1030
	const ut8 endbr64[] = { 0xf3, 0x0f, 0x1e, 0xfa };
	memcpy(img + 0x60, endbr64, sizeof(endbr64));
	write_rel32_insn(img, 0x64, NORET_JMP_REL32_OP, NORET_IMG_BASE + 0x30);

	// 0x1070: indirect jump thunk: jmp qword ptr [rip + delta -> 0x1030]
	img[0x70] = 0xff;
	img[0x71] = 0x25;
	rz_write_at_le32(img, (ut32)(st32)((NORET_IMG_BASE + 0x30) - (NORET_IMG_BASE + 0x70 + NORET_JMP_IND_SZ)), 0x72);

	// 0x1080: conditional branch before noreturn -> must NOT be inferred noreturn
	img[0x80] = 0x85;
	img[0x81] = 0xff; // test edi, edi
	write_je_rel32(img, 0x82, NORET_IMG_BASE + 0x30);
	img[0x88] = NORET_RET_BYTE;

	// 0x1200..: depth-exceeding jmp chain ending at noreturn target
	for (ut32 i = 0; i < NORET_CHAIN_LEN; i++) {
		size_t off = NORET_CHAIN_BASE_OFF + (size_t)i * NORET_CHAIN_STRIDE;
		ut64 target = (i + 1 == NORET_CHAIN_LEN)
			? (NORET_IMG_BASE + 0x30)
			: (NORET_IMG_BASE + NORET_CHAIN_BASE_OFF + (ut64)(i + 1) * NORET_CHAIN_STRIDE);
		write_rel32_insn(img, off, NORET_JMP_REL32_OP, target);
	}

	mu_assert_true(rz_io_write_at(core->io, NORET_IMG_BASE, img, sizeof(img)), "write image");

	mu_assert_false(rz_analysis_noreturn_at(core->analysis, NORET_IMG_BASE + 0x00),
		"2-node cycle must terminate and return false");
	mu_assert_true(rz_analysis_noreturn_at(core->analysis, NORET_IMG_BASE + 0x40),
		"multi-insn wrapper calling returning helper then noreturn must return true");
	mu_assert_true(rz_analysis_noreturn_at(core->analysis, NORET_IMG_BASE + 0x60),
		"endbr64 + jmp noreturn thunk must return true");
	mu_assert_true(rz_analysis_noreturn_at(core->analysis, NORET_IMG_BASE + 0x70),
		"indirect jmp to noreturn slot must return true");
	mu_assert_false(rz_analysis_noreturn_at(core->analysis, NORET_IMG_BASE + 0x80),
		"branching function must not be inferred noreturn");
	mu_assert_false(rz_analysis_noreturn_at(core->analysis, NORET_IMG_BASE + NORET_CHAIN_BASE_OFF),
		"chain exceeding max depth must terminate and return false");
	mu_assert_false(rz_analysis_noreturn_at(core->analysis, 0x99990000),
		"unmapped address must return false");

	rz_core_free(core);
	mu_end;
}

bool test_noreturn_cfg_tailcall_propagation(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x400", RZ_PERM_RWX, NORET_IMG_BASE);
	mu_assert_notnull(cf, "open malloc://0x400");
	rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, NORET_IMG_BASE, NORET_IMG_SIZE);
	rz_config_set_string(core->config, "asm.arch", "x86");
	rz_config_set_integer(core->config, "asm.bits", 64);

	ut8 img[NORET_IMG_SIZE];
	memset(img, NORET_NOP_BYTE, sizeof(img));

	// 0x1000: base noreturn sink (infinite loop: jmp 0x1000)
	img[0x00] = 0xeb;
	img[0x01] = 0xfe;

	// 0x1020: tail-call wrapper: mov edi, 1; jmp 0x1000
	const ut8 mov_edi_1[] = { 0xbf, 0x01, 0x00, 0x00, 0x00 };
	memcpy(img + 0x20, mov_edi_1, sizeof(mov_edi_1));
	write_rel32_insn(img, 0x25, NORET_JMP_REL32_OP, NORET_IMG_BASE + 0x00);

	// 0x1040: caller calling tail-call wrapper followed by dead ret:
	// push rbp; call 0x1020; nop; ret
	img[0x40] = 0x55;
	write_rel32_insn(img, 0x41, NORET_CALL_REL32_OP, NORET_IMG_BASE + 0x20);
	img[0x46] = NORET_NOP_BYTE;
	img[0x47] = NORET_RET_BYTE;

	// 0x1060: returning function: ret
	img[0x60] = NORET_RET_BYTE;

	// 0x1080: conditional jump to external returning function + noreturn fallthrough:
	// test edi, edi; je 0x1060; call 0x1000; ret
	img[0x80] = 0x85;
	img[0x81] = 0xff;
	write_je_rel32(img, 0x82, NORET_IMG_BASE + 0x60);
	write_rel32_insn(img, 0x88, NORET_CALL_REL32_OP, NORET_IMG_BASE + 0x00);
	img[0x8d] = NORET_RET_BYTE;

	// 0x10a0: indirect tail-jump to data-only noreturn IAT/GOT slot 0x10f0 (no function at 0x10f0)
	img[0xa0] = 0xff;
	img[0xa1] = 0x25;
	rz_write_at_le32(img, (ut32)(st32)((NORET_IMG_BASE + 0xf0) - (NORET_IMG_BASE + 0xa0 + NORET_JMP_IND_SZ)), 0xa2);

	// 0x10b0: indirect call to data-only noreturn IAT/GOT slot 0x10f0 followed by dead ret
	img[0xb0] = 0xff;
	img[0xb1] = 0x15;
	rz_write_at_le32(img, (ut32)(st32)((NORET_IMG_BASE + 0xf0) - (NORET_IMG_BASE + 0xb0 + NORET_JMP_IND_SZ)), 0xb2);
	img[0xb6] = NORET_RET_BYTE;

	// 0x10c0: dynamic vtable/register indirect jump `jmp qword [rax + 0x1000]` must NOT be noreturn
	img[0xc0] = 0xff;
	img[0xc1] = 0xa0;
	rz_write_at_le32(img, (ut32)NORET_IMG_BASE, 0xc2);

	// 0x10d0: dynamic register indirect call `call rax; nop; ret` with a speculative CALL xref
	// to a noreturn target must NOT chop the block or mark the caller noreturn
	img[0xd0] = 0xff;
	img[0xd1] = 0xd0;
	img[0xd2] = NORET_NOP_BYTE;
	img[0xd3] = NORET_RET_BYTE;

	mu_assert_true(rz_io_write_at(core->io, NORET_IMG_BASE, img, sizeof(img)), "write image");

	// Analyze all functions BEFORE marking 0x1000 and data slot 0x10f0 noreturn
	RzAnalysisFunction *f_sink = rz_analysis_create_function(core->analysis, "sink", NORET_IMG_BASE + 0x00, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *f_tail = rz_analysis_create_function(core->analysis, "tail_wrap", NORET_IMG_BASE + 0x20, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *f_caller = rz_analysis_create_function(core->analysis, "caller_wrap", NORET_IMG_BASE + 0x40, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *f_ret = rz_analysis_create_function(core->analysis, "ret_fcn", NORET_IMG_BASE + 0x60, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *f_cond = rz_analysis_create_function(core->analysis, "cond_ext", NORET_IMG_BASE + 0x80, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *f_ind = rz_analysis_create_function(core->analysis, "ind_tail", NORET_IMG_BASE + 0xa0, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *f_ind_call = rz_analysis_create_function(core->analysis, "ind_call", NORET_IMG_BASE + 0xb0, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *f_vtable = rz_analysis_create_function(core->analysis, "vtable_jmp", NORET_IMG_BASE + 0xc0, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *f_rcall = rz_analysis_create_function(core->analysis, "rcall_fcn", NORET_IMG_BASE + 0xd0, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(f_sink, "f_sink");
	mu_assert_notnull(f_tail, "f_tail");
	mu_assert_notnull(f_caller, "f_caller");
	mu_assert_notnull(f_ret, "f_ret");
	mu_assert_notnull(f_cond, "f_cond");
	mu_assert_notnull(f_ind, "f_ind");
	mu_assert_notnull(f_ind_call, "f_ind_call");
	mu_assert_notnull(f_vtable, "f_vtable");
	mu_assert_notnull(f_rcall, "f_rcall");

	rz_analysis_fcn(core->analysis, f_sink, f_sink->addr, 0x10, RZ_ANALYSIS_XREF_TYPE_NULL);
	rz_analysis_fcn(core->analysis, f_tail, f_tail->addr, 0x10, RZ_ANALYSIS_XREF_TYPE_NULL);
	rz_analysis_fcn(core->analysis, f_caller, f_caller->addr, 0x10, RZ_ANALYSIS_XREF_TYPE_NULL);
	rz_analysis_fcn(core->analysis, f_ret, f_ret->addr, 0x10, RZ_ANALYSIS_XREF_TYPE_NULL);
	rz_analysis_fcn(core->analysis, f_cond, f_cond->addr, 0x10, RZ_ANALYSIS_XREF_TYPE_NULL);
	rz_analysis_fcn(core->analysis, f_ind, f_ind->addr, 0x10, RZ_ANALYSIS_XREF_TYPE_NULL);
	rz_analysis_fcn(core->analysis, f_ind_call, f_ind_call->addr, 0x10, RZ_ANALYSIS_XREF_TYPE_NULL);
	rz_analysis_fcn(core->analysis, f_vtable, f_vtable->addr, 0x10, RZ_ANALYSIS_XREF_TYPE_NULL);
	rz_analysis_fcn(core->analysis, f_rcall, f_rcall->addr, 0x10, RZ_ANALYSIS_XREF_TYPE_NULL);

	// Register xrefs for tail jumps and calls (f_ind / f_ind_call use DATA xrefs to data-only slot 0x10f0)
	rz_analysis_xrefs_set(core->analysis, NORET_IMG_BASE + 0x25, NORET_IMG_BASE + 0x00, RZ_ANALYSIS_XREF_TYPE_CODE);
	rz_analysis_xrefs_set(core->analysis, NORET_IMG_BASE + 0x41, NORET_IMG_BASE + 0x20, RZ_ANALYSIS_XREF_TYPE_CALL);
	rz_analysis_xrefs_set(core->analysis, NORET_IMG_BASE + 0x88, NORET_IMG_BASE + 0x00, RZ_ANALYSIS_XREF_TYPE_CALL);
	rz_analysis_xrefs_set(core->analysis, NORET_IMG_BASE + 0xa0, NORET_IMG_BASE + 0xf0, RZ_ANALYSIS_XREF_TYPE_DATA);
	rz_analysis_xrefs_set(core->analysis, NORET_IMG_BASE + 0xb0, NORET_IMG_BASE + 0xf0, RZ_ANALYSIS_XREF_TYPE_DATA);
	rz_analysis_xrefs_set(core->analysis, NORET_IMG_BASE + 0xd0, NORET_IMG_BASE + 0x00, RZ_ANALYSIS_XREF_TYPE_CALL);

	rz_analysis_noreturn_add(core->analysis, NULL, f_sink->addr);
	rz_analysis_noreturn_add(core->analysis, NULL, NORET_IMG_BASE + 0xf0);
	rz_core_analysis_propagate_noreturn(core, UT64_MAX);

	mu_assert_true(f_sink->is_noreturn, "sink must be noreturn");
	mu_assert_true(f_tail->is_noreturn, "tail-call wrapper must become noreturn");
	mu_assert_true(f_caller->is_noreturn, "caller of tail-call wrapper must become noreturn");
	mu_assert_true(f_ind->is_noreturn, "indirect tail-jump to data-only noreturn slot must become noreturn");
	mu_assert_true(f_ind_call->is_noreturn, "indirect call to data-only noreturn slot must become noreturn");
	mu_assert_false(f_ret->is_noreturn, "returning function must not be noreturn");
	mu_assert_false(f_cond->is_noreturn, "conditional jump to returning external fcn must not be noreturn");
	mu_assert_false(f_vtable->is_noreturn, "register-indexed indirect jump must not become noreturn");
	mu_assert_false(f_rcall->is_noreturn, "dynamic register indirect call must not become noreturn");
	mu_assert_eq(rz_analysis_function_linear_size(f_rcall), 4, "dynamic register indirect call must not chop fallthrough");

	rz_core_free(core);

	// 32-bit x86 absolute MJMP `jmp dword [0x10f0]` to data-only noreturn IAT slot
	{
		RzCore *c32 = rz_core_new();
		mu_assert_notnull(c32, "c32");
		RzCoreFile *cf32 = rz_core_file_open(c32, "malloc://0x400", RZ_PERM_RWX, NORET_IMG_BASE);
		mu_assert_notnull(cf32, "open 32-bit malloc");
		rz_io_map_add(c32->io, cf32->fd, RZ_PERM_RWX, 0, NORET_IMG_BASE, NORET_IMG_SIZE);
		rz_config_set_string(c32->config, "asm.arch", "x86");
		rz_config_set_integer(c32->config, "asm.bits", 32);
		ut8 img32[NORET_IMG_SIZE];
		memset(img32, NORET_NOP_BYTE, sizeof(img32));
		// 0x1000: jmp dword [0x10f0] -> ff 25 f0 10 00 00
		img32[0] = 0xff;
		img32[1] = 0x25;
		rz_write_at_le32(img32, (ut32)(NORET_IMG_BASE + 0xf0), 2);
		mu_assert_true(rz_io_write_at(c32->io, NORET_IMG_BASE, img32, sizeof(img32)), "write img32");
		RzAnalysisFunction *f_mjmp = rz_analysis_create_function(c32->analysis, "mjmp_iat", NORET_IMG_BASE, RZ_ANALYSIS_FCN_TYPE_FCN);
		mu_assert_notnull(f_mjmp, "f_mjmp");
		rz_analysis_fcn(c32->analysis, f_mjmp, f_mjmp->addr, 0x10, RZ_ANALYSIS_XREF_TYPE_NULL);
		rz_analysis_xrefs_set(c32->analysis, NORET_IMG_BASE, NORET_IMG_BASE + 0xf0, RZ_ANALYSIS_XREF_TYPE_DATA);
		rz_analysis_noreturn_add(c32->analysis, NULL, NORET_IMG_BASE + 0xf0);
		rz_core_analysis_propagate_noreturn(c32, UT64_MAX);
		mu_assert_true(f_mjmp->is_noreturn, "32-bit MJMP to data-only noreturn IAT slot must become noreturn");
		rz_core_free(c32);
	}
	mu_end;
}

#undef NORET_IMG_BASE
#undef NORET_IMG_SIZE
#undef NORET_NOP_BYTE
#undef NORET_RET_BYTE
#undef NORET_JMP_REL32_OP
#undef NORET_CALL_REL32_OP
#undef NORET_REL32_INSN_SZ
#undef NORET_JE_REL32_SZ
#undef NORET_JMP_IND_SZ
#undef NORET_CHAIN_LEN
#undef NORET_CHAIN_STRIDE
#undef NORET_CHAIN_BASE_OFF

bool test_noreturn_golang_symbols(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "analysis");

	mu_assert_true(rz_analysis_noreturn_at_name(analysis, "runtime.gopanic"), "runtime.gopanic");
	mu_assert_true(rz_analysis_noreturn_at_name(analysis, "sym.go.runtime.throw"), "sym.go.runtime.throw");
	mu_assert_true(rz_analysis_noreturn_at_name(analysis, "sym.runtime.panicIndexU"), "sym.runtime.panicIndexU");
	mu_assert_true(rz_analysis_noreturn_at_name(analysis, "runtime.goPanicSlice3Alen"), "runtime.goPanicSlice3Alen");
	mu_assert_true(rz_analysis_noreturn_at_name(analysis, "runtime.fatalthrow.abi0"), "runtime.fatalthrow.abi0");
	mu_assert_true(rz_analysis_noreturn_at_name(analysis, "os.Exit.abiinternal"), "os.Exit.abiinternal");
	mu_assert_true(rz_analysis_noreturn_at_name(analysis, "syscall.Exit"), "syscall.Exit");

	mu_assert_false(rz_analysis_noreturn_at_name(analysis, ""), "empty");
	mu_assert_false(rz_analysis_noreturn_at_name(analysis, "runtime.panicCheck1"), "panicCheck1 returns");
	mu_assert_false(rz_analysis_noreturn_at_name(analysis, "runtime.gopanic.func1"), "closure returns");
	mu_assert_false(rz_analysis_noreturn_at_name(analysis, "runtime.throw.deferwrap1"), "deferwrap returns");
	mu_assert_false(rz_analysis_noreturn_at_name(analysis, "main.main"), "main.main returns");

	rz_analysis_free(analysis);
	mu_end;
}

static bool run_indirect_branch_test(const ut8 *img, size_t img_size,
	ut64 exp_jump, ut64 exp_fail, size_t exp_bbs) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x200", RZ_PERM_RWX, 0x1000);
	mu_assert_notnull(cf, "open malloc://0x200");
	rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, 0x1000, 0x200);
	rz_config_set_string(core->config, "asm.arch", "x86");
	rz_config_set_integer(core->config, "asm.bits", 64);
	core->analysis->opt.jmptbl = true;
	mu_assert_true(rz_io_write_at(core->io, 0x1000, img, img_size), "write code");

	RzAnalysisFunction *fcn = rz_analysis_create_function(
		core->analysis, "fcn_ind", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "create function");
	rz_analysis_fcn(core->analysis, fcn, 0x1000, img_size, RZ_ANALYSIS_XREF_TYPE_NULL);

	RzAnalysisBlock *entry = rz_analysis_get_block_at(core->analysis, 0x1000);
	mu_assert_notnull(entry, "entry block exists");
	mu_assert_eq(entry->jump, exp_jump, "expected jump target");
	mu_assert_eq(entry->fail, exp_fail, "expected fail target");
	mu_assert_eq(rz_pvector_len(fcn->bbs), exp_bbs, "expected basic block count");

	rz_core_free(core);
	return true;
}

bool test_indirect_reg_branch_resolution(void) {
	ut8 img[0x200];

	// Case 1: 2-way CMOV + signed 32-bit delta table load + add + jmp reg
	memset(img, 0x90, sizeof(img));
	const ut8 cmov_delta[] = {
		0x48, 0x8d, 0x05, 0x39, 0x00, 0x00, 0x00, // lea rax, [rip + 0x39] -> 0x1040
		0x85, 0xff, // test edi, edi
		0x48, 0x63, 0x48, 0x00, // movsxd rcx, dword [rax + 0]
		0x48, 0x63, 0x50, 0x04, // movsxd rdx, dword [rax + 4]
		0x48, 0x0f, 0x44, 0xca, // cmove rcx, rdx
		0x48, 0x01, 0xc8, // add rax, rcx
		0xff, 0xe0 // jmp rax
	};
	memcpy(img, cmov_delta, sizeof(cmov_delta));
	rz_write_at_le32(img, 0x40, 0x40); // 0x1040 + 0x40 = 0x1080
	rz_write_at_le32(img, 0x50, 0x44); // 0x1040 + 0x50 = 0x1090
	img[0x80] = 0xc3;
	img[0x90] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), 0x1080, 0x1090, 3),
		"2-way cmov delta branch");

	// Case 2: 2-way 64-bit pointer table load + mov reg, reg + sub + cmov
	memset(img, 0x90, sizeof(img));
	const ut8 ptr64_sub[] = {
		0x48, 0x8d, 0x05, 0x39, 0x00, 0x00, 0x00, // lea rax, [rip + 0x39] -> 0x1040
		0x48, 0x8b, 0x48, 0x00, // mov rcx, qword [rax + 0]
		0x48, 0x8b, 0x50, 0x08, // mov rdx, qword [rax + 8]
		0x48, 0x89, 0xce, // mov rsi, rcx
		0x48, 0x0f, 0x44, 0xf2, // cmove rsi, rdx
		0x48, 0xc7, 0xc7, 0x10, 0x00, 0x00, 0x00, // mov rdi, 0x10
		0x48, 0x29, 0xfe, // sub rsi, rdi
		0xff, 0xe6 // jmp rsi
	};
	memcpy(img, ptr64_sub, sizeof(ptr64_sub));
	rz_write_at_le64(img, 0x1090, 0x40); // 0x1090 - 0x10 = 0x1080
	rz_write_at_le64(img, 0x10a0, 0x48); // 0x10a0 - 0x10 = 0x1090
	img[0x80] = 0xc3;
	img[0x90] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), 0x1080, 0x1090, 3),
		"2-way 64-bit pointer table + sub");

	// Case 3: 1-way 32-bit zero-ext load + movsxd reg, reg + add + stack store
	memset(img, 0x90, sizeof(img));
	const ut8 zext_sxd[] = {
		0x48, 0x8d, 0x05, 0x39, 0x00, 0x00, 0x00, // lea rax, [rip + 0x39] -> 0x1040
		0x8b, 0x48, 0x00, // mov ecx, dword [rax + 0]
		0x48, 0x63, 0xd1, // movsxd rdx, ecx
		0x48, 0x89, 0x54, 0x24, 0x08, // mov qword [rsp + 8], rdx
		0x48, 0x01, 0xd0, // add rax, rdx
		0xff, 0xe0 // jmp rax
	};
	memcpy(img, zext_sxd, sizeof(zext_sxd));
	rz_write_at_le32(img, 0x40, 0x40); // 0x1040 + 0x40 = 0x1080
	img[0x80] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), 0x1080, UT64_MAX, 2),
		"1-way mov32 + movsxd reg + store");

	// Case 4: 2-way direct LEA + CMOV + dedup CMOV + jmp reg
	memset(img, 0x90, sizeof(img));
	const ut8 cmov_lea[] = {
		0x48, 0x8d, 0x05, 0x79, 0x00, 0x00, 0x00, // lea rax, [rip + 0x79] -> 0x1080
		0x48, 0x8d, 0x0d, 0x82, 0x00, 0x00, 0x00, // lea rcx, [rip + 0x82] -> 0x1090
		0x85, 0xff, // test edi, edi
		0x48, 0x0f, 0x45, 0xc1, // cmovne rax, rcx
		0x48, 0x0f, 0x44, 0xc1, // cmove rax, rcx (dedup)
		0xff, 0xe0 // jmp rax
	};
	memcpy(img, cmov_lea, sizeof(cmov_lea));
	img[0x80] = 0xc3;
	img[0x90] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), 0x1080, 0x1090, 3),
		"2-way cmov lea with dedup");

	// Case 5: negative tests — out-of-range delta, >2-way CMOV overflow,
	// clobbering ops (call, xor, imul, xchg, partial al write), gs: load, SIB UJMP
	memset(img, 0x90, sizeof(img));
	memcpy(img, cmov_delta, sizeof(cmov_delta));
	rz_write_at_le32(img, 0x40, 0x40);
	rz_write_at_le32(img, 0x70000000, 0x44);
	img[0x80] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
		"out-of-range cmov delta rejected");

	// 3-way CMOV exceeds max 2 values -> cleared
	memset(img, 0x90, sizeof(img));
	const ut8 cmov_three[] = {
		0x48, 0x8d, 0x05, 0x79, 0x00, 0x00, 0x00, // lea rax, [0x1080]
		0x48, 0x8d, 0x0d, 0x82, 0x00, 0x00, 0x00, // lea rcx, [0x1090]
		0x48, 0x8d, 0x15, 0x8b, 0x00, 0x00, 0x00, // lea rdx, [0x10a0]
		0x48, 0x0f, 0x44, 0xc1, // cmove rax, rcx
		0x48, 0x0f, 0x45, 0xc2, // cmovne rax, rdx (>2 -> clear)
		0xff, 0xe0 // jmp rax
	};
	memcpy(img, cmov_three, sizeof(cmov_three));
	img[0x80] = img[0x90] = img[0xa0] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
		"3-way cmov overflow rejected");

	// Call clobber
	memset(img, 0x90, sizeof(img));
	const ut8 call_clobber[] = {
		0x48, 0x8d, 0x05, 0x79, 0x00, 0x00, 0x00, // lea rax, [0x1080]
		0xe8, 0x84, 0x00, 0x00, 0x00, // call 0x1090
		0xff, 0xe0 // jmp rax
	};
	memcpy(img, call_clobber, sizeof(call_clobber));
	img[0x80] = img[0x90] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
		"call clobber invalidates tracked jump target");

	// Partial register write (xor al, al) clears rax
	memset(img, 0x90, sizeof(img));
	const ut8 partial_clobber[] = {
		0x48, 0x8d, 0x05, 0x79, 0x00, 0x00, 0x00, // lea rax, [0x1080]
		0x30, 0xc0, // xor al, al
		0xff, 0xe0 // jmp rax
	};
	memcpy(img, partial_clobber, sizeof(partial_clobber));
	img[0x80] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
		"partial register write invalidates rax");

	// Unhandled op (imul) resets tracked state
	memset(img, 0x90, sizeof(img));
	const ut8 imul_clobber[] = {
		0x48, 0x8d, 0x05, 0x79, 0x00, 0x00, 0x00, // lea rax, [0x1080]
		0x48, 0x0f, 0xaf, 0xc1, // imul rax, rcx
		0xff, 0xe0 // jmp rax
	};
	memcpy(img, imul_clobber, sizeof(imul_clobber));
	img[0x80] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
		"imul resets tracked state");

	// Memory-indirect SIB jump (jmp qword [rax + rcx*8]) must not resolve to rax
	memset(img, 0x90, sizeof(img));
	const ut8 sib_ujmp[] = {
		0x48, 0x8d, 0x05, 0x79, 0x00, 0x00, 0x00, // lea rax, [0x1080]
		0xff, 0x24, 0xc8 // jmp qword [rax + rcx*8]
	};
	memcpy(img, sib_ujmp, sizeof(sib_ujmp));
	img[0x80] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
		"memory-indirect SIB ujmp not misresolved to base reg");

	// Segment-prefixed load (mov rax, qword gs:[rax + 0]) rejected
	memset(img, 0x90, sizeof(img));
	const ut8 gs_load[] = {
		0x48, 0x8d, 0x05, 0x39, 0x00, 0x00, 0x00, // lea rax, [0x1040]
		0x65, 0x48, 0x8b, 0x40, 0x00, // mov rax, qword gs:[rax]
		0xff, 0xe0 // jmp rax
	};
	memcpy(img, gs_load, sizeof(gs_load));
	rz_write_at_le64(img, 0x1080, 0x40);
	img[0x80] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
		"segment-prefixed memory load rejected");

	// Tracked rbp store must reset state (not skipped as frame spill)
	memset(img, 0x90, sizeof(img));
	const ut8 tracked_bp_store[] = {
		0x48, 0x8d, 0x2d, 0x39, 0x00, 0x00, 0x00, // lea rbp, [0x1040]
		0x48, 0x89, 0x55, 0x00, // mov qword [rbp + 0], rdx
		0x48, 0x8b, 0x45, 0x00, // mov rax, qword [rbp + 0]
		0xff, 0xe0 // jmp rax
	};
	memcpy(img, tracked_bp_store, sizeof(tracked_bp_store));
	rz_write_at_le64(img, 0x1080, 0x40);
	img[0x80] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
		"tracked rbp store invalidates tracked state");

	// Non-allowlisted reg-dst op (xchg) resets tracked state
	memset(img, 0x90, sizeof(img));
	const ut8 xchg_clobber[] = {
		0x48, 0x8d, 0x05, 0x79, 0x00, 0x00, 0x00, // lea rax, [0x1080]
		0x48, 0x91, // xchg rax, rcx
		0xff, 0xe0 // jmp rax
	};
	memcpy(img, xchg_clobber, sizeof(xchg_clobber));
	img[0x80] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
		"xchg resets tracked state");

	// 32-bit truncation deduplicates colliding low-32-bit values
	memset(img, 0x90, sizeof(img));
	const ut8 trunc32_dedup[] = {
		0x48, 0xb9, 0x80, 0x10, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, // mov rcx, 0x100001080
		0x48, 0xba, 0x80, 0x10, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, // mov rdx, 0x200001080
		0x0f, 0x44, 0xca, // cmove ecx, edx -> 0x1080 (dedup)
		0xff, 0xe1 // jmp rcx
	};
	memcpy(img, trunc32_dedup, sizeof(trunc32_dedup));
	img[0x80] = 0xc3;
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), 0x1080, UT64_MAX, 2),
		"32-bit truncation deduplicates values");

	// Indirect jump to function prelude (push rbp; mov rbp, rsp) rejected as tail call
	memset(img, 0x90, sizeof(img));
	const ut8 jmp_tail[] = {
		0x48, 0x8d, 0x05, 0x79, 0x00, 0x00, 0x00, // lea rax, [rip + 0x79] -> 0x1080
		0x85, 0xff, // test edi, edi
		0xff, 0xe0 // jmp rax
	};
	memcpy(img, jmp_tail, sizeof(jmp_tail));
	img[0x80] = 0x55; // push rbp
	img[0x81] = 0x48;
	img[0x82] = 0x89;
	img[0x83] = 0xe5; // mov rbp, rsp
	img[0x84] = 0xc3; // ret
	mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
		"indirect jump to function prelude rejected");

	// Indirect jump to an existing external function is not absorbed into caller
	{
		memset(img, 0x90, sizeof(img));
		memcpy(img, jmp_tail, sizeof(jmp_tail));
		img[0x80] = 0xc3;
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core");
		RzCoreFile *cf = rz_core_file_open(core, "malloc://0x200", RZ_PERM_RWX, 0x1000);
		mu_assert_notnull(cf, "open malloc://0x200");
		rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, 0x1000, 0x200);
		rz_config_set_string(core->config, "asm.arch", "x86");
		rz_config_set_integer(core->config, "asm.bits", 64);
		core->analysis->opt.jmptbl = true;
		mu_assert_true(rz_io_write_at(core->io, 0x1000, img, sizeof(img)), "write code");

		RzAnalysisFunction *callee = rz_analysis_create_function(
			core->analysis, "fcn_callee", 0x1080, RZ_ANALYSIS_FCN_TYPE_FCN);
		mu_assert_notnull(callee, "create callee");
		RzAnalysisFunction *fcn = rz_analysis_create_function(
			core->analysis, "fcn_caller", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
		mu_assert_notnull(fcn, "create caller");
		rz_analysis_fcn(core->analysis, fcn, 0x1000, sizeof(img), RZ_ANALYSIS_XREF_TYPE_NULL);

		RzAnalysisBlock *entry = rz_analysis_get_block_at(core->analysis, 0x1000);
		mu_assert_notnull(entry, "entry block exists");
		mu_assert_eq(entry->jump, UT64_MAX, "external function target not resolved as intra-fcn jump");
		mu_assert_eq(entry->fail, UT64_MAX, "external function target fail unset");
		mu_assert_eq(rz_pvector_len(fcn->bbs), 1, "caller does not absorb external function");
		rz_core_free(core);
	}

	// 32-bit address-size override (0x67) memory load masks upper 32 bits of base reg
	{
		memset(img, 0x90, sizeof(img));
		const ut8 addr32_load[] = {
			0x48, 0xb8, 0x40, 0x10, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, // mov rax, 0x100001040
			0x67, 0x48, 0x8b, 0x00, // mov rax, qword [eax]
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, addr32_load, sizeof(addr32_load));
		rz_write_at_le64(img, 0x1080, 0x40); // low 32-bit addr 0x1040 -> 0x1080
		img[0x80] = 0xc3;
		img[0x90] = 0xc3;

		ut8 hi_img[0x200];
		memset(hi_img, 0, sizeof(hi_img));
		rz_write_at_le64(hi_img, 0x1090, 0x40); // unmasked 64-bit addr 0x100001040 -> 0x1090

		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core");
		RzCoreFile *cf_lo = rz_core_file_open(core, "malloc://0x200", RZ_PERM_RWX, 0x1000);
		mu_assert_notnull(cf_lo, "open low map");
		rz_io_map_add(core->io, cf_lo->fd, RZ_PERM_RWX, 0, 0x1000, 0x200);
		RzCoreFile *cf_hi = rz_core_file_open(core, "malloc://0x200", RZ_PERM_RW, 0x100001000ULL);
		mu_assert_notnull(cf_hi, "open high map");
		rz_io_map_add(core->io, cf_hi->fd, RZ_PERM_RW, 0, 0x100001000ULL, 0x200);
		rz_config_set_string(core->config, "asm.arch", "x86");
		rz_config_set_integer(core->config, "asm.bits", 64);
		core->analysis->opt.jmptbl = true;
		mu_assert_true(rz_io_write_at(core->io, 0x1000, img, sizeof(img)), "write low image");
		mu_assert_true(rz_io_write_at(core->io, 0x100001000ULL, hi_img, sizeof(hi_img)), "write high image");

		RzAnalysisFunction *fcn = rz_analysis_create_function(
			core->analysis, "fcn_addr32", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
		mu_assert_notnull(fcn, "create addr32 function");
		rz_analysis_fcn(core->analysis, fcn, 0x1000, sizeof(img), RZ_ANALYSIS_XREF_TYPE_NULL);

		RzAnalysisBlock *entry = rz_analysis_get_block_at(core->analysis, 0x1000);
		mu_assert_notnull(entry, "entry block exists");
		mu_assert_eq(entry->jump, 0x1080, "32-bit addr-size load reads masked 0x1040, not 0x100001040");
		mu_assert_eq(entry->fail, UT64_MAX, "addr32 fail unset");
		mu_assert_eq(rz_pvector_len(fcn->bbs), 2, "addr32 resolves only masked target");
		rz_core_free(core);
	}

	// No-ops (endbr64, nop, cmp, test), untracked & cleared rbp stores,
	// ds:/ss: loads, dst-only clobber ops, and invalid/untracked/16-bit operand paths
	// on unrelated registers preserve the tracked jump target in rax
	{
		memset(img, 0x90, sizeof(img));
		const ut8 noops_clobbers_segs[] = {
			0xf3, 0x0f, 0x1e, 0xfa, // endbr64
			0x90, // nop
			0x83, 0xff, 0x00, // cmp edi, 0
			0x85, 0xff, // test edi, edi
			0x48, 0xc7, 0xc0, 0x80, 0x11, 0x00, 0x00, // mov rax, 0x1180
			0x48, 0x89, 0x4d, 0xf8, // mov qword [rbp - 8], rcx (untracked rbp store)
			0x48, 0xc7, 0xc5, 0x80, 0x11, 0x00, 0x00, // mov rbp, 0x1180
			0x48, 0x31, 0xed, // xor rbp, rbp (clear rbp slot -> count == 0)
			0x48, 0x89, 0x4d, 0xf8, // mov qword [rbp - 8], rcx (cleared rbp store)
			0x36, 0x48, 0x8b, 0x40, 0x00, // mov rax, qword ss:[rax + 0] -> 0x1188
			0x3e, 0x48, 0x8b, 0x40, 0x00, // mov rax, qword ds:[rax + 0] -> 0x11c0
			0x48, 0xc7, 0xc1, 0x80, 0x11, 0x00, 0x00, // mov rcx, 0x1180
			0x48, 0x83, 0xe1, 0x01, // and rcx, 1
			0x48, 0x83, 0xc9, 0x01, // or rcx, 1
			0x48, 0xd1, 0xe1, // shl rcx, 1
			0x48, 0xd1, 0xe9, // shr rcx, 1
			0x48, 0xd1, 0xf9, // sar rcx, 1
			0x48, 0xf7, 0xd1, // not rcx
			0x48, 0xf7, 0xd9, // neg rcx
			0x48, 0x0f, 0xb6, 0xc9, // movzx rcx, cl
			0x48, 0x0f, 0xbe, 0xc9, // movsx rcx, cl
			0x0f, 0x94, 0xc1, // sete cl
			0x48, 0x8d, 0x4b, 0x08, // lea rcx, [rbx + 8] (non-RIP lea -> clear rcx)
			0x8e, 0xd8, // mov ds, ax (non-GPR dst -> intra_bb_clear reg->type != GPR)
			0x48, 0x8c, 0xd9, // mov rcx, ds (non-GPR src -> intra_bb_reg_key reg->type != GPR)
			0x48, 0x89, 0xe2, // mov rdx, rsp (untracked src reg)
			0x48, 0xc7, 0xc6, 0x80, 0x11, 0x00, 0x00, // mov rsi, 0x1180
			0x48, 0x31, 0xf6, // xor rsi, rsi (clear rsi slot -> count == 0)
			0x48, 0x89, 0xce, // mov rsi, rcx (cleared src reg)
			0x66, 0x89, 0xd9, // mov cx, bx (16-bit reg mov -> key < 0)
			0x66, 0xb9, 0x80, 0x11, // mov cx, 0x1180 (16-bit imm -> intra_bb_set key < 0)
			0x48, 0x8b, 0x0c, 0x50, // mov rcx, qword [rax + rdx*2] (regdelta/mul)
			0x48, 0x8b, 0x0c, 0x25, 0x80, 0x11, 0x00, 0x00, // mov rcx, qword [0x1180] (!s0->reg)
			0x49, 0x8b, 0x0c, 0x24, // mov rcx, qword [r12] (untracked base)
			0x48, 0x8b, 0x0e, // mov rcx, qword [rsi] (cleared base -> count == 0)
			0x66, 0x0f, 0x44, 0xcb, // cmove cx, bx (16-bit cmov)
			0x4c, 0x0f, 0x44, 0xe0, // cmove r12, rax (untracked dst)
			0x48, 0x0f, 0x44, 0xc8, // cmove rcx, rax (cleared dst)
			0x48, 0xc7, 0xc2, 0x80, 0x11, 0x00, 0x00, // mov rdx, 0x1180
			0x49, 0x0f, 0x44, 0xd4, // cmove rdx, r12 (untracked src)
			0x48, 0xc7, 0xc2, 0x80, 0x11, 0x00, 0x00, // mov rdx, 0x1180
			0x48, 0x0f, 0x44, 0xd1, // cmove rdx, rcx (cleared src)
			0x66, 0x01, 0xd9, // add cx, bx (16-bit add)
			0x49, 0x01, 0xc4, // add r12, rax (untracked dst)
			0x48, 0x01, 0xc1, // add rcx, rax (cleared dst)
			0x48, 0xc7, 0xc2, 0x80, 0x11, 0x00, 0x00, // mov rdx, 0x1180
			0x4c, 0x01, 0xe2, // add rdx, r12 (untracked src)
			0x48, 0xc7, 0xc2, 0x80, 0x11, 0x00, 0x00, // mov rdx, 0x1180
			0x48, 0x01, 0xca, // add rdx, rcx (cleared src)
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, noops_clobbers_segs, sizeof(noops_clobbers_segs));
		rz_write_at_le64(img, 0x1188, 0x180);
		rz_write_at_le64(img, 0x11c0, 0x188);
		img[0x1c0] = 0xc3;
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), 0x11c0, UT64_MAX, 2),
			"noops, seg loads, clobbers, and unrelated invalid ops preserve rax");

		// cmov with memory source and add with immediate source preserve unrelated tracked regs
		memset(img, 0x90, sizeof(img));
		const ut8 cmov_mem_preserve[] = {
			0x48, 0xc7, 0xc0, 0x80, 0x10, 0x00, 0x00, // mov rax, 0x1080
			0x48, 0x0f, 0x44, 0x08, // cmove rcx, qword [rax]
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, cmov_mem_preserve, sizeof(cmov_mem_preserve));
		img[0x80] = 0xc3;
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), 0x1080, UT64_MAX, 2),
			"cmov with mem src clears only dst, preserving rax");

		memset(img, 0x90, sizeof(img));
		const ut8 add_imm_preserve[] = {
			0x48, 0xc7, 0xc0, 0x80, 0x10, 0x00, 0x00, // mov rax, 0x1080
			0x48, 0x83, 0xc1, 0x10, // add rcx, 0x10 (unrelated)
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, add_imm_preserve, sizeof(add_imm_preserve));
		img[0x80] = 0xc3;
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), 0x1080, UT64_MAX, 2),
			"add with imm src clears only dst, preserving rax");
	}

	// 2-way movsxd reg, reg and 2x2 cmov/add overflow exits
	{
		memset(img, 0x90, sizeof(img));
		const ut8 movsxd_two[] = {
			0xb9, 0x40, 0x00, 0x00, 0x00, // mov ecx, 0x40
			0xba, 0x50, 0x00, 0x00, 0x00, // mov edx, 0x50
			0x0f, 0x44, 0xca, // cmove ecx, edx
			0x48, 0x63, 0xc9, // movsxd rcx, ecx
			0x48, 0xc7, 0xc0, 0x40, 0x10, 0x00, 0x00, // mov rax, 0x1040
			0x48, 0x01, 0xc8, // add rax, rcx
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, movsxd_two, sizeof(movsxd_two));
		img[0x80] = img[0x90] = 0xc3;
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), 0x1080, 0x1090, 3),
			"2-way movsxd reg, reg resolves both targets");

		// 2-val cmov 2-val overflows mid-loop
		memset(img, 0x90, sizeof(img));
		const ut8 cmov_2x2[] = {
			0x48, 0xc7, 0xc0, 0x80, 0x10, 0x00, 0x00, // mov rax, 0x1080
			0x48, 0xc7, 0xc1, 0x90, 0x10, 0x00, 0x00, // mov rcx, 0x1090
			0x48, 0x0f, 0x44, 0xc1, // cmove rax, rcx
			0x48, 0xc7, 0xc2, 0xa0, 0x10, 0x00, 0x00, // mov rdx, 0x10a0
			0x48, 0xc7, 0xc3, 0xb0, 0x10, 0x00, 0x00, // mov rbx, 0x10b0
			0x48, 0x0f, 0x44, 0xd3, // cmove rdx, rbx
			0x48, 0x0f, 0x45, 0xc2, // cmovne rax, rdx (>2 -> mid-loop overflow)
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, cmov_2x2, sizeof(cmov_2x2));
		img[0x80] = img[0x90] = img[0xa0] = img[0xb0] = 0xc3;
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"2x2 cmov overflow rejected");

		// 2-val add 2-val overflows mid-loop
		memset(img, 0x90, sizeof(img));
		const ut8 add_2x2[] = {
			0x48, 0xc7, 0xc0, 0x40, 0x10, 0x00, 0x00, // mov rax, 0x1040
			0x48, 0xc7, 0xc1, 0x50, 0x10, 0x00, 0x00, // mov rcx, 0x1050
			0x48, 0x0f, 0x44, 0xc1, // cmove rax, rcx
			0x48, 0xc7, 0xc2, 0x40, 0x00, 0x00, 0x00, // mov rdx, 0x40
			0x48, 0xc7, 0xc3, 0x60, 0x00, 0x00, 0x00, // mov rbx, 0x60
			0x48, 0x0f, 0x44, 0xd3, // cmove rdx, rbx
			0x48, 0x01, 0xd0, // add rax, rdx (4 values -> overflow)
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, add_2x2, sizeof(add_2x2));
		img[0x80] = img[0x90] = img[0xa0] = img[0xb0] = 0xc3;
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"2x2 add overflow rejected");
	}

	// Memory load failure paths: non-4/8 width, addr overflow, unmapped, straddling end of map
	{
		memset(img, 0x90, sizeof(img));
		const ut8 mem_width2[] = {
			0x48, 0xc7, 0xc0, 0x40, 0x10, 0x00, 0x00, // mov rax, 0x1040
			0x66, 0x8b, 0x00, // mov ax, word [rax] (width 2)
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, mem_width2, sizeof(mem_width2));
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"width-2 memory load rejected");

		memset(img, 0x90, sizeof(img));
		const ut8 mem_ovf[] = {
			0x48, 0xb8, 0xfc, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // mov rax, -4
			0x48, 0x8b, 0x00, // mov rax, qword [rax] (UT64_ADD_OVFCHK)
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, mem_ovf, sizeof(mem_ovf));
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"overflowing memory load address rejected");

		memset(img, 0x90, sizeof(img));
		const ut8 mem_unmapped[] = {
			0x48, 0xc7, 0xc0, 0x00, 0x00, 0x05, 0x00, // mov rax, 0x50000
			0x48, 0x8b, 0x00, // mov rax, qword [rax]
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, mem_unmapped, sizeof(mem_unmapped));
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"unmapped memory load rejected");

		memset(img, 0x90, sizeof(img));
		const ut8 mem_straddle[] = {
			0x48, 0xc7, 0xc0, 0xfc, 0x11, 0x00, 0x00, // mov rax, 0x11fc
			0x48, 0x8b, 0x00, // mov rax, qword [rax] (0x11fc..0x1203 straddles map end)
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, mem_straddle, sizeof(mem_straddle));
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"straddling end-of-map load rejected");
	}

	// Entry guards, non-CPU family, rsp write, non-simple mem stores, 3-operand has_s1
	{
		// Single-instruction BB (bb->ninstr < 2)
		memset(img, 0x90, sizeof(img));
		img[0] = 0xff;
		img[1] = 0xe0; // jmp rax
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"single-instruction rjmp BB skipped");

		// >128 instructions BB (bb->ninstr > INTRA_BB_MAX_INSTR)
		memset(img, 0x90, sizeof(img));
		for (size_t i = 0; i < 130; i++) {
			img[i * 2] = 0x85;
			img[i * 2 + 1] = 0xff; // test edi, edi
		}
		const ut8 tail_mov_jmp[] = {
			0x48, 0xc7, 0xc0, 0xc0, 0x11, 0x00, 0x00, // mov rax, 0x11c0
			0x85, 0xff, // test edi, edi
			0xff, 0xe0 // jmp rax
		};
		memcpy(img + 260, tail_mov_jmp, sizeof(tail_mov_jmp));
		img[0x1c0] = 0xc3;
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), 0x11c0, UT64_MAX, 2),
			"over-128-instruction BB resolves within trailing 128-insn window");

		// Non-CPU family instruction (lfence -> RZ_ANALYSIS_OP_FAMILY_THREAD) resets state
		memset(img, 0x90, sizeof(img));
		const ut8 fence_reset[] = {
			0x48, 0xc7, 0xc0, 0x80, 0x10, 0x00, 0x00, // mov rax, 0x1080
			0x0f, 0xae, 0xe8, // lfence (RZ_ANALYSIS_OP_FAMILY_THREAD)
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, fence_reset, sizeof(fence_reset));
		img[0x80] = 0xc3;
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"non-CPU lfence op resets tracked state");

		// Stack pointer write (sub rsp, 0x10) resets state
		memset(img, 0x90, sizeof(img));
		const ut8 rsp_write[] = {
			0x48, 0xc7, 0xc0, 0x80, 0x10, 0x00, 0x00, // mov rax, 0x1080
			0x48, 0x83, 0xec, 0x10, // sub rsp, 0x10
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, rsp_write, sizeof(rsp_write));
		img[0x80] = 0xc3;
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"rsp modification resets tracked state");

		// Indexed stack store [rsp + rcx] and absolute mem store [0x1040] reset state
		memset(img, 0x90, sizeof(img));
		const ut8 mem_store_idx[] = {
			0x48, 0xc7, 0xc0, 0x80, 0x10, 0x00, 0x00, // mov rax, 0x1080
			0x48, 0x89, 0x14, 0x0c, // mov qword [rsp + rcx], rdx
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, mem_store_idx, sizeof(mem_store_idx));
		img[0x80] = 0xc3;
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"indexed stack store resets tracked state");

		memset(img, 0x90, sizeof(img));
		const ut8 mem_store_abs[] = {
			0x48, 0xc7, 0xc0, 0x80, 0x10, 0x00, 0x00, // mov rax, 0x1080
			0x48, 0x89, 0x14, 0x25, 0x40, 0x10, 0x00, 0x00, // mov qword [0x1040], rdx
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, mem_store_abs, sizeof(mem_store_abs));
		img[0x80] = 0xc3;
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"absolute mem store resets tracked state");

		// 3-operand instruction (shld -> op_fillval populates src[1], has_s1 == true) resets state
		memset(img, 0x90, sizeof(img));
		const ut8 three_op[] = {
			0x48, 0xc7, 0xc0, 0x80, 0x10, 0x00, 0x00, // mov rax, 0x1080
			0x48, 0x0f, 0xa4, 0xd1, 0x01, // shld rcx, rdx, 1 (has_s1 == true)
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, three_op, sizeof(three_op));
		img[0x80] = 0xc3;
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"3-operand shld resets tracked state");
	}

	// Target validation edge cases: 0, UT64_MAX, self-jmp, maxoff, jmpabove,
	// self-fcn-entry recursion, noreturn, noncode, non-x86 / 32-bit / jmptbl=false
	{
		// target == 0
		memset(img, 0x90, sizeof(img));
		const ut8 tgt_zero[] = {
			0x48, 0xc7, 0xc0, 0x00, 0x00, 0x00, 0x00, // mov rax, 0
			0x85, 0xff, // test edi, edi
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, tgt_zero, sizeof(tgt_zero));
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"zero target rejected");

		// target == UT64_MAX
		memset(img, 0x90, sizeof(img));
		const ut8 tgt_max[] = {
			0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, // mov rax, -1
			0x85, 0xff, // test edi, edi
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, tgt_max, sizeof(tgt_max));
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"UT64_MAX target rejected");

		// target == jmp_addr (self-loop at 0x1009)
		memset(img, 0x90, sizeof(img));
		const ut8 tgt_self_jmp[] = {
			0x48, 0xc7, 0xc0, 0x09, 0x10, 0x00, 0x00, // mov rax, 0x1009
			0x85, 0xff, // test edi, edi
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, tgt_self_jmp, sizeof(tgt_self_jmp));
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), UT64_MAX, UT64_MAX, 1),
			"self-jmp target rejected");

		// target == fcn->addr (self-entry jump allowed when jmpabove=true)
		memset(img, 0x90, sizeof(img));
		const ut8 tgt_fcn_entry[] = {
			0x48, 0xc7, 0xc0, 0x00, 0x10, 0x00, 0x00, // mov rax, 0x1000
			0x85, 0xff, // test edi, edi
			0xff, 0xe0 // jmp rax
		};
		memcpy(img, tgt_fcn_entry, sizeof(tgt_fcn_entry));
		mu_assert_true(run_indirect_branch_test(img, sizeof(img), 0x1000, UT64_MAX, 1),
			"jump to own function entry allowed");

		// Custom option tests: maxoffset, jmpabove=false, noreturn, noncode, jmptbl=false
		const ut8 mov_1080_jmp[] = {
			0x48, 0xc7, 0xc0, 0x80, 0x10, 0x00, 0x00, // mov rax, 0x1080
			0x85, 0xff, // test edi, edi
			0xff, 0xe0 // jmp rax
		};
		const ut8 mov_1010_jmp[] = {
			0x48, 0xc7, 0xc0, 0x10, 0x10, 0x00, 0x00, // mov rax, 0x1010
			0x85, 0xff, // test edi, edi
			0xff, 0xe0 // jmp rax
		};

		// target > jmp_addr + maxoff
		{
			memset(img, 0x90, sizeof(img));
			memcpy(img, mov_1080_jmp, sizeof(mov_1080_jmp));
			img[0x80] = 0xc3;
			RzCore *core = rz_core_new();
			mu_assert_notnull(core, "core");
			RzCoreFile *cf = rz_core_file_open(core, "malloc://0x400", RZ_PERM_RWX, 0x1000);
			mu_assert_notnull(cf, "open");
			rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, 0x1000, 0x400);
			rz_config_set_string(core->config, "asm.arch", "x86");
			rz_config_set_integer(core->config, "asm.bits", 64);
			core->analysis->opt.jmptbl = true;
			core->analysis->opt.jmptbl_maxoffset = 0x20;
			mu_assert_true(rz_io_write_at(core->io, 0x1000, img, sizeof(img)), "write");
			RzAnalysisFunction *fcn = rz_analysis_create_function(
				core->analysis, "fcn_maxoff", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
			mu_assert_notnull(fcn, "fcn");
			rz_analysis_fcn(core->analysis, fcn, 0x1000, sizeof(img), RZ_ANALYSIS_XREF_TYPE_NULL);
			RzAnalysisBlock *entry = rz_analysis_get_block_at(core->analysis, 0x1000);
			mu_assert_notnull(entry, "entry");
			mu_assert_eq(entry->jump, UT64_MAX, "target > jmp_addr + maxoff rejected");

			// target < jmp_addr - maxoff with jmpabove=true
			memset(img, 0x90, sizeof(img));
			img[0x10] = 0xc3;
			memcpy(img + 0x80, mov_1010_jmp, sizeof(mov_1010_jmp));
			mu_assert_true(rz_io_write_at(core->io, 0x1000, img, sizeof(img)), "write");
			RzAnalysisFunction *fcn2 = rz_analysis_create_function(
				core->analysis, "fcn_minoff", 0x1080, RZ_ANALYSIS_FCN_TYPE_FCN);
			mu_assert_notnull(fcn2, "fcn2");
			core->analysis->opt.jmpabove = true;
			rz_analysis_fcn(core->analysis, fcn2, 0x1080, 0x80, RZ_ANALYSIS_XREF_TYPE_NULL);
			RzAnalysisBlock *b2 = rz_analysis_get_block_at(core->analysis, 0x1080);
			mu_assert_notnull(b2, "b2");
			mu_assert_eq(b2->jump, UT64_MAX, "target < jmp_addr - maxoff rejected");
			rz_core_free(core);
		}

		// jmpabove = false: reject target < fcn->addr, accept target >= fcn->addr
		{
			memset(img, 0x90, sizeof(img));
			img[0x10] = 0xc3;
			memcpy(img + 0x80, mov_1010_jmp, sizeof(mov_1010_jmp));
			RzCore *core = rz_core_new();
			mu_assert_notnull(core, "core");
			RzCoreFile *cf = rz_core_file_open(core, "malloc://0x400", RZ_PERM_RWX, 0x1000);
			mu_assert_notnull(cf, "open");
			rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, 0x1000, 0x400);
			rz_config_set_string(core->config, "asm.arch", "x86");
			rz_config_set_integer(core->config, "asm.bits", 64);
			core->analysis->opt.jmptbl = true;
			core->analysis->opt.jmpabove = false;
			mu_assert_true(rz_io_write_at(core->io, 0x1000, img, sizeof(img)), "write");
			RzAnalysisFunction *fcn_below = rz_analysis_create_function(
				core->analysis, "fcn_below", 0x1080, RZ_ANALYSIS_FCN_TYPE_FCN);
			mu_assert_notnull(fcn_below, "fcn_below");
			rz_analysis_fcn(core->analysis, fcn_below, 0x1080, 0x80, RZ_ANALYSIS_XREF_TYPE_NULL);
			RzAnalysisBlock *b_below = rz_analysis_get_block_at(core->analysis, 0x1080);
			mu_assert_notnull(b_below, "b_below");
			mu_assert_eq(b_below->jump, UT64_MAX, "jmpabove=false rejects target < fcn->addr");

			// Forward jump with jmpabove=false & noncode=true succeeds (jump to 0x10c0, avoiding fcn_below at 0x1080)
			const ut8 mov_10c0_jmp[] = {
				0x48, 0xc7, 0xc0, 0xc0, 0x10, 0x00, 0x00, // mov rax, 0x10c0
				0x85, 0xff, // test edi, edi
				0xff, 0xe0 // jmp rax
			};
			memset(img, 0x90, sizeof(img));
			memcpy(img, mov_10c0_jmp, sizeof(mov_10c0_jmp));
			img[0xc0] = 0xc3;
			mu_assert_true(rz_io_write_at(core->io, 0x1000, img, sizeof(img)), "write");
			core->analysis->opt.noncode = true;
			RzAnalysisFunction *fcn_fwd = rz_analysis_create_function(
				core->analysis, "fcn_fwd", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
			mu_assert_notnull(fcn_fwd, "fcn_fwd");
			rz_analysis_fcn(core->analysis, fcn_fwd, 0x1000, 0x40, RZ_ANALYSIS_XREF_TYPE_NULL);
			RzAnalysisBlock *b_fwd = rz_analysis_get_block_at(core->analysis, 0x1000);
			mu_assert_notnull(b_fwd, "b_fwd");
			mu_assert_eq(b_fwd->jump, 0x10c0, "jmpabove=false + noncode=true accepts forward target");
			rz_core_free(core);
		}

		// noreturn target rejected; jmptbl=false skipped; 32-bit x86 skipped; arm64 skipped
		{
			memset(img, 0x90, sizeof(img));
			memcpy(img, mov_1080_jmp, sizeof(mov_1080_jmp));
			img[0x80] = 0xc3;
			RzCore *core = rz_core_new();
			mu_assert_notnull(core, "core");
			RzCoreFile *cf = rz_core_file_open(core, "malloc://0x400", RZ_PERM_RWX, 0x1000);
			mu_assert_notnull(cf, "open");
			rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, 0x1000, 0x400);
			rz_config_set_string(core->config, "asm.arch", "x86");
			rz_config_set_integer(core->config, "asm.bits", 64);
			core->analysis->opt.jmptbl = true;
			mu_assert_true(rz_io_write_at(core->io, 0x1000, img, sizeof(img)), "write");
			rz_analysis_noreturn_add(core->analysis, NULL, 0x1080);
			RzAnalysisFunction *fcn_nr = rz_analysis_create_function(
				core->analysis, "fcn_nr", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
			mu_assert_notnull(fcn_nr, "fcn_nr");
			rz_analysis_fcn(core->analysis, fcn_nr, 0x1000, sizeof(img), RZ_ANALYSIS_XREF_TYPE_NULL);
			RzAnalysisBlock *b_nr = rz_analysis_get_block_at(core->analysis, 0x1000);
			mu_assert_notnull(b_nr, "b_nr");
			mu_assert_eq(b_nr->jump, UT64_MAX, "noreturn target rejected");

			// jmptbl = false
			core->analysis->opt.jmptbl = false;
			RzAnalysisFunction *fcn_nojt = rz_analysis_create_function(
				core->analysis, "fcn_nojt", 0x1100, RZ_ANALYSIS_FCN_TYPE_FCN);
			mu_assert_notnull(fcn_nojt, "fcn_nojt");
			mu_assert_true(rz_io_write_at(core->io, 0x1100, mov_1080_jmp, sizeof(mov_1080_jmp)), "write nojt");
			rz_analysis_fcn(core->analysis, fcn_nojt, 0x1100, 0x40, RZ_ANALYSIS_XREF_TYPE_NULL);
			RzAnalysisBlock *b_nojt = rz_analysis_get_block_at(core->analysis, 0x1100);
			mu_assert_notnull(b_nojt, "b_nojt");
			mu_assert_eq(b_nojt->jump, UT64_MAX, "jmptbl=false skips resolver");

			// 32-bit x86 (with intervening test so op_is_known_reg_jump does not intercept)
			core->analysis->opt.jmptbl = true;
			rz_config_set_integer(core->config, "asm.bits", 32);
			const ut8 x86_32_jmp[] = { 0xb8, 0x80, 0x10, 0x00, 0x00, 0x85, 0xff, 0xff, 0xe0 }; // mov eax, 0x1080; test edi, edi; jmp eax
			mu_assert_true(rz_io_write_at(core->io, 0x1140, x86_32_jmp, sizeof(x86_32_jmp)), "write x86-32");
			RzAnalysisFunction *fcn_32 = rz_analysis_create_function(
				core->analysis, "fcn_x86_32", 0x1140, RZ_ANALYSIS_FCN_TYPE_FCN);
			mu_assert_notnull(fcn_32, "fcn_32");
			rz_analysis_fcn(core->analysis, fcn_32, 0x1140, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			RzAnalysisBlock *b_32 = rz_analysis_get_block_at(core->analysis, 0x1140);
			mu_assert_notnull(b_32, "b_32");
			mu_assert_eq(b_32->jump, UT64_MAX, "x86-32 skips resolver");

			// Huge jmptbl_maxoffset exercises 0-floor clamping and high map exercises UT64_MAX-ceiling clamping
			rz_config_set_integer(core->config, "asm.bits", 64);
			core->analysis->opt.jmptbl_maxoffset = UT32_MAX;
			core->analysis->opt.jmpabove = true;
			rz_analysis_noreturn_drop(core->analysis, "0x1080");
			const ut8 mov_10a0_jmp[] = {
				0x48, 0xc7, 0xc0, 0xa0, 0x10, 0x00, 0x00, // mov rax, 0x10a0
				0x85, 0xff, // test edi, edi
				0xff, 0xe0 // jmp rax
			};
			mu_assert_true(rz_io_write_at(core->io, 0x1160, mov_10a0_jmp, sizeof(mov_10a0_jmp)), "write ovf maxoff");
			ut8 ret_op = 0xc3;
			mu_assert_true(rz_io_write_at(core->io, 0x10a0, &ret_op, 1), "write ret at 0x10a0");
			RzAnalysisFunction *fcn_ovf = rz_analysis_create_function(
				core->analysis, "fcn_ovf_maxoff", 0x1160, RZ_ANALYSIS_FCN_TYPE_FCN);
			mu_assert_notnull(fcn_ovf, "fcn_ovf");
			rz_analysis_fcn(core->analysis, fcn_ovf, 0x1160, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			RzAnalysisBlock *b_ovf = rz_analysis_get_block_at(core->analysis, 0x1160);
			mu_assert_notnull(b_ovf, "b_ovf");
			mu_assert_eq(b_ovf->jump, 0x10a0, "huge maxoffset skips underflow check cleanly");

			// High address near UT64_MAX exercises UT64_ADD_OVFCHK(jmp_addr, maxoff)
			const ut64 hi_base = 0xfffffffffffff000ULL;
			RzCoreFile *cf_top = rz_core_file_open(core, "malloc://0x200", RZ_PERM_RWX, hi_base);
			mu_assert_notnull(cf_top, "open top map");
			rz_io_map_add(core->io, cf_top->fd, RZ_PERM_RWX, 0, hi_base, 0x200);
			const ut8 hi_lea_jmp[] = {
				0x48, 0x8d, 0x05, 0x79, 0x00, 0x00, 0x00, // lea rax, [rip + 0x79] -> hi_base + 0x80
				0x85, 0xff, // test edi, edi
				0xff, 0xe0 // jmp rax
			};
			mu_assert_true(rz_io_write_at(core->io, hi_base, hi_lea_jmp, sizeof(hi_lea_jmp)), "write hi_lea_jmp");
			mu_assert_true(rz_io_write_at(core->io, hi_base + 0x80, &ret_op, 1), "write hi ret");
			RzAnalysisFunction *fcn_top = rz_analysis_create_function(
				core->analysis, "fcn_top_ovf", hi_base, RZ_ANALYSIS_FCN_TYPE_FCN);
			mu_assert_notnull(fcn_top, "fcn_top");
			rz_analysis_fcn(core->analysis, fcn_top, hi_base, 0x100, RZ_ANALYSIS_XREF_TYPE_NULL);
			RzAnalysisBlock *b_top = rz_analysis_get_block_at(core->analysis, hi_base);
			mu_assert_notnull(b_top, "b_top");
			mu_assert_eq(b_top->jump, hi_base + 0x80, "high addr skips UT64_ADD_OVFCHK cleanly");

			// lea with iop.ptr == 0 at 0x1000 exercises iop.ptr == 0 branch
			const ut8 lea_zero_ptr[] = {
				0x48, 0x8d, 0x0d, 0xf9, 0xef, 0xff, 0xff, // lea rcx, [rip - 0x1007] -> ptr == 0
				0x48, 0xc7, 0xc0, 0xa0, 0x10, 0x00, 0x00, // mov rax, 0x10a0
				0x85, 0xff, // test edi, edi
				0xff, 0xe0 // jmp rax
			};
			mu_assert_true(rz_io_write_at(core->io, 0x1000, lea_zero_ptr, sizeof(lea_zero_ptr)), "write lea_zero_ptr");
			rz_analysis_function_delete(fcn_nr);
			RzAnalysisFunction *fcn_zptr = rz_analysis_create_function(
				core->analysis, "fcn_zptr", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
			mu_assert_notnull(fcn_zptr, "fcn_zptr");
			rz_analysis_fcn(core->analysis, fcn_zptr, 0x1000, 0x40, RZ_ANALYSIS_XREF_TYPE_NULL);
			RzAnalysisBlock *b_zptr = rz_analysis_get_block_at(core->analysis, 0x1000);
			mu_assert_notnull(b_zptr, "b_zptr");
			mu_assert_eq(b_zptr->jump, 0x10a0, "lea ptr==0 cleared rcx without breaking rax");

			// Standard switch jump table sets bb->switch_op != NULL, skipping intra-BB resolver
			const ut8 jmptbl_code[] = {
				0x83, 0xff, 0x02, // 0x1050: cmp edi, 2
				0x77, 0x15, // 0x1053: ja 0x106a
				0x48, 0x8d, 0x05, 0x14, 0x00, 0x00, 0x00, // 0x1055: lea rax, [rip + 0x14] -> 0x1070
				0x48, 0x63, 0x14, 0xb8, // 0x105c: movsxd rdx, dword [rax + rdi*4]
				0x48, 0x01, 0xd0, // 0x1060: add rax, rdx
				0xff, 0xe0, // 0x1063: jmp rax
				0x90, 0x90, 0x90, 0x90, 0x90, // pad to 0x106a
				0xc3 // 0x106a: ret
			};
			ut8 jt_img[0x40];
			memset(jt_img, 0x90, sizeof(jt_img));
			memcpy(jt_img, jmptbl_code, sizeof(jmptbl_code));
			rz_write_at_le32(jt_img, 0x10, 0x20); // 0x1070 + 0x10 = 0x1080
			rz_write_at_le32(jt_img, 0x14, 0x24); // 0x1070 + 0x14 = 0x1084
			rz_write_at_le32(jt_img, 0x18, 0x28); // 0x1070 + 0x18 = 0x1088
			jt_img[0x30] = 0xc3; // 0x1080
			jt_img[0x34] = 0xc3; // 0x1084
			jt_img[0x38] = 0xc3; // 0x1088
			mu_assert_true(rz_io_write_at(core->io, 0x1050, jt_img, sizeof(jt_img)), "write jmptbl");
			RzAnalysisFunction *fcn_jt = rz_analysis_create_function(
				core->analysis, "fcn_jt", 0x1050, RZ_ANALYSIS_FCN_TYPE_FCN);
			mu_assert_notnull(fcn_jt, "fcn_jt");
			rz_analysis_fcn(core->analysis, fcn_jt, 0x1050, sizeof(jt_img), RZ_ANALYSIS_XREF_TYPE_NULL);
			RzAnalysisBlock *b_jt = rz_analysis_get_block_at(core->analysis, 0x1055);
			mu_assert_notnull(b_jt, "b_jt");
			mu_assert_notnull(b_jt->switch_op, "standard jmptbl sets bb->switch_op");

			// Non-x86 (arm64 br x0)
			rz_config_set_string(core->config, "asm.arch", "arm");
			rz_config_set_integer(core->config, "asm.bits", 64);
			const ut8 arm64_br[] = { 0x00, 0x00, 0x1f, 0xd6 }; // br x0
			mu_assert_true(rz_io_write_at(core->io, 0x1180, arm64_br, sizeof(arm64_br)), "write arm64");
			RzAnalysisFunction *fcn_arm = rz_analysis_create_function(
				core->analysis, "fcn_arm64", 0x1180, RZ_ANALYSIS_FCN_TYPE_FCN);
			mu_assert_notnull(fcn_arm, "fcn_arm");
			rz_analysis_fcn(core->analysis, fcn_arm, 0x1180, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			RzAnalysisBlock *b_arm = rz_analysis_get_block_at(core->analysis, 0x1180);
			mu_assert_notnull(b_arm, "b_arm");
			mu_assert_eq(b_arm->jump, UT64_MAX, "arm64 skips resolver");

			// Soundness & coverage cases on x86-64:
			rz_config_set_string(core->config, "asm.arch", "x86");
			rz_config_set_integer(core->config, "asm.bits", 64);

			// 1) btc rax, 0 mutates rax (CMP with ACC_W) -> must not resolve stale target
			const ut8 btc_case[] = {
				0x48, 0xc7, 0xc0, 0xa0, 0x10, 0x00, 0x00, // mov rax, 0x10a0
				0x48, 0x0f, 0xba, 0xf8, 0x00, // btc rax, 0
				0xff, 0xe0 // jmp rax
			};
			mu_assert_true(rz_io_write_at(core->io, 0x11a0, btc_case, sizeof(btc_case)), "write btc_case");
			RzAnalysisFunction *f_btc = rz_analysis_create_function(core->analysis, "f_btc", 0x11a0, RZ_ANALYSIS_FCN_TYPE_FCN);
			rz_analysis_fcn(core->analysis, f_btc, 0x11a0, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			mu_assert_eq(rz_analysis_get_block_at(core->analysis, 0x11a0)->jump, UT64_MAX, "btc invalidates rax");

			// 2) cmpsq mutates rsi/rdi -> must not be treated as no-op
			const ut8 cmps_case[] = {
				0x48, 0xc7, 0xc6, 0xa0, 0x10, 0x00, 0x00, // mov rsi, 0x10a0
				0x48, 0xa7, // cmpsq
				0xff, 0xe6 // jmp rsi
			};
			mu_assert_true(rz_io_write_at(core->io, 0x11c0, cmps_case, sizeof(cmps_case)), "write cmps_case");
			RzAnalysisFunction *f_cmps = rz_analysis_create_function(core->analysis, "f_cmps", 0x11c0, RZ_ANALYSIS_FCN_TYPE_FCN);
			rz_analysis_fcn(core->analysis, f_cmps, 0x11c0, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			mu_assert_eq(rz_analysis_get_block_at(core->analysis, 0x11c0)->jump, UT64_MAX, "cmpsq resets state");

			// 3) xchg qword [rsp + 8], rax overwrites rax -> must not be skipped as stack spill
			const ut8 xchg_case[] = {
				0x48, 0xc7, 0xc0, 0xa0, 0x10, 0x00, 0x00, // mov rax, 0x10a0
				0x48, 0x87, 0x44, 0x24, 0x08, // xchg [rsp+8], rax
				0xff, 0xe0 // jmp rax
			};
			mu_assert_true(rz_io_write_at(core->io, 0x11e0, xchg_case, sizeof(xchg_case)), "write xchg_case");
			RzAnalysisFunction *f_xchg = rz_analysis_create_function(core->analysis, "f_xchg", 0x11e0, RZ_ANALYSIS_FCN_TYPE_FCN);
			rz_analysis_fcn(core->analysis, f_xchg, 0x11e0, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			mu_assert_eq(rz_analysis_get_block_at(core->analysis, 0x11e0)->jump, UT64_MAX, "xchg [rsp] invalidates rax");

			// 4) adc / sbb / movbe must not propagate as plain add / sub / mov
			const ut8 adc_case[] = {
				0x48, 0xc7, 0xc0, 0x90, 0x10, 0x00, 0x00, // mov rax, 0x1090
				0x48, 0xc7, 0xc3, 0x10, 0x00, 0x00, 0x00, // mov rbx, 0x10
				0x48, 0x11, 0xd8, // adc rax, rbx
				0xff, 0xe0 // jmp rax
			};
			mu_assert_true(rz_io_write_at(core->io, 0x1200, adc_case, sizeof(adc_case)), "write adc_case");
			RzAnalysisFunction *f_adc = rz_analysis_create_function(core->analysis, "f_adc", 0x1200, RZ_ANALYSIS_FCN_TYPE_FCN);
			rz_analysis_fcn(core->analysis, f_adc, 0x1200, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			mu_assert_eq(rz_analysis_get_block_at(core->analysis, 0x1200)->jump, UT64_MAX, "adc does not propagate");

			const ut8 sbb_case[] = {
				0x48, 0xc7, 0xc0, 0xb0, 0x10, 0x00, 0x00, // mov rax, 0x10b0
				0x48, 0xc7, 0xc3, 0x10, 0x00, 0x00, 0x00, // mov rbx, 0x10
				0x48, 0x19, 0xd8, // sbb rax, rbx
				0xff, 0xe0 // jmp rax
			};
			mu_assert_true(rz_io_write_at(core->io, 0x1220, sbb_case, sizeof(sbb_case)), "write sbb_case");
			RzAnalysisFunction *f_sbb = rz_analysis_create_function(core->analysis, "f_sbb", 0x1220, RZ_ANALYSIS_FCN_TYPE_FCN);
			rz_analysis_fcn(core->analysis, f_sbb, 0x1220, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			mu_assert_eq(rz_analysis_get_block_at(core->analysis, 0x1220)->jump, UT64_MAX, "sbb does not propagate");

			ut8 ptr_slot[8];
			rz_write_le64(ptr_slot, 0x10a0);
			mu_assert_true(rz_io_write_at(core->io, 0x12f0, ptr_slot, sizeof(ptr_slot)), "write ptr_slot");
			const ut8 movbe_case[] = {
				0x48, 0xc7, 0xc3, 0xf0, 0x12, 0x00, 0x00, // mov rbx, 0x12f0
				0x48, 0x0f, 0x38, 0xf0, 0x03, // movbe rax, [rbx]
				0xff, 0xe0 // jmp rax
			};
			mu_assert_true(rz_io_write_at(core->io, 0x1240, movbe_case, sizeof(movbe_case)), "write movbe_case");
			RzAnalysisFunction *f_movbe = rz_analysis_create_function(core->analysis, "f_movbe", 0x1240, RZ_ANALYSIS_FCN_TYPE_FCN);
			rz_analysis_fcn(core->analysis, f_movbe, 0x1240, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			mu_assert_eq(rz_analysis_get_block_at(core->analysis, 0x1240)->jump, UT64_MAX, "movbe does not propagate");

			// 5) rol rcx, 1 clobbers only rcx (dst) and preserves rax
			const ut8 rol_case[] = {
				0x48, 0xc7, 0xc0, 0xa0, 0x10, 0x00, 0x00, // mov rax, 0x10a0
				0x48, 0xd1, 0xc1, // rol rcx, 1
				0xff, 0xe0 // jmp rax
			};
			mu_assert_true(rz_io_write_at(core->io, 0x1260, rol_case, sizeof(rol_case)), "write rol_case");
			RzAnalysisFunction *f_rol = rz_analysis_create_function(core->analysis, "f_rol", 0x1260, RZ_ANALYSIS_FCN_TYPE_FCN);
			rz_analysis_fcn(core->analysis, f_rol, 0x1260, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			mu_assert_eq(rz_analysis_get_block_at(core->analysis, 0x1260)->jump, 0x10a0, "rol rcx preserves rax");

			// 6) imp. flag rejection
			rz_flag_set(core->flags, "sym.imp.exit", 0x10a0, 1);
			const ut8 imp_case[] = {
				0x48, 0xc7, 0xc0, 0xa0, 0x10, 0x00, 0x00, // mov rax, 0x10a0
				0x90, // nop
				0xff, 0xe0 // jmp rax
			};
			mu_assert_true(rz_io_write_at(core->io, 0x12a0, imp_case, sizeof(imp_case)), "write imp_case");
			RzAnalysisFunction *f_imp = rz_analysis_create_function(core->analysis, "f_imp", 0x12a0, RZ_ANALYSIS_FCN_TYPE_FCN);
			rz_analysis_fcn(core->analysis, f_imp, 0x12a0, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
			mu_assert_eq(rz_analysis_get_block_at(core->analysis, 0x12a0)->jump, UT64_MAX, "imp. target rejected");

			rz_core_free(core);
		}
	}

	mu_end;
}

bool test_rz_analysis_function_get_arg_idx(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "analysis");
	mu_assert_true(rz_analysis_use(analysis, "x86"), "use x86");
	mu_assert_true(rz_analysis_set_bits(analysis, 64), "set 64 bits");
	rz_analysis_cc_set(analysis, "rax amd64(rdi, rsi, stack)");

	RzAnalysisFunction *empty = rz_analysis_create_function(analysis, "empty_fn", 0x100, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(empty, "empty_fn");
	rz_analysis_function_set_cc(analysis, empty, "amd64");
	mu_assert_null(rz_analysis_function_get_arg_idx(analysis, empty, 0), "empty fn arg 0 is NULL");

	RzAnalysisFunction *fcn = rz_analysis_create_function(analysis, "arg_fn", 0x200, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "arg_fn");
	rz_analysis_function_set_cc(analysis, fcn, "amd64");

	RzAnalysisVarStorage reg_sto = {
		.type = RZ_ANALYSIS_VAR_STORAGE_REG,
		.reg = "rdi",
	};
	RzAnalysisVar *v0 = rz_analysis_function_set_var(fcn, &reg_sto, NULL, 8, "arg0");
	mu_assert_notnull(v0, "set arg0");

	RzAnalysisVarStorage stack_sto = {
		.type = RZ_ANALYSIS_VAR_STORAGE_STACK,
		.stack_off = 8,
	};
	RzAnalysisVar *v1 = rz_analysis_function_set_var(fcn, &stack_sto, NULL, 8, "arg1");
	mu_assert_notnull(v1, "set arg1");

	// Repeated rz_analysis_function_args calls must not inflate fcn->argnum
	RzPVector *args1 = rz_analysis_function_args(analysis, fcn);
	mu_assert_notnull(args1, "args1");
	mu_assert_eq(rz_pvector_len(args1), 2, "args1 len");
	mu_assert_eq(fcn->argnum, 2, "argnum after first call");
	rz_pvector_free(args1);

	RzPVector *args2 = rz_analysis_function_args(analysis, fcn);
	mu_assert_notnull(args2, "args2");
	mu_assert_eq(rz_pvector_len(args2), 2, "args2 len");
	mu_assert_eq(fcn->argnum, 2, "argnum stable after second call");
	rz_pvector_free(args2);

	mu_assert_ptreq(rz_analysis_function_get_arg_idx(analysis, fcn, 0), v0, "arg index 0");
	mu_assert_ptreq(rz_analysis_function_get_arg_idx(analysis, fcn, 1), v1, "arg index 1");
	mu_assert_null(rz_analysis_function_get_arg_idx(analysis, fcn, 2), "arg index == len returns NULL");
	mu_assert_null(rz_analysis_function_get_arg_idx(analysis, fcn, 99), "arg index > len returns NULL");

	rz_analysis_free(analysis);
	mu_end;
}

static bool test_fcn_bp_checked_inline(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x100", RZ_PERM_RWX, 0x1000);
	mu_assert_notnull(cf, "open malloc://0x100");
	rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, 0x1000, 0x100);
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);

	// 0x1000: push rbp; mov rbp, rsp; pop rbp; ret
	const ut8 keep_bp[] = { 0x55, 0x48, 0x89, 0xe5, 0x5d, 0xc3 };
	mu_assert_true(rz_io_write_at(core->io, 0x1000, keep_bp, sizeof(keep_bp)), "write keep_bp");
	RzAnalysisFunction *f_keep = rz_analysis_create_function(core->analysis, "keep_bp", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(f_keep, "create keep_bp");
	rz_analysis_fcn(core->analysis, f_keep, 0x1000, sizeof(keep_bp), RZ_ANALYSIS_XREF_TYPE_NULL);
	mu_assert_true(f_keep->bp_checked, "x86-64 function marked bp_checked inline");
	mu_assert_true(f_keep->bp_frame, "frame-preserving function keeps bp_frame");
	rz_analysis_function_check_bp_use(f_keep);
	mu_assert_true(f_keep->bp_frame, "bp_frame stays true after check_bp_use");

	// 0x1020: push rbp; mov rbp, rsp; mov rbp, rax; pop rbp; ret
	const ut8 clobber_bp[] = { 0x55, 0x48, 0x89, 0xe5, 0x48, 0x89, 0xc5, 0x5d, 0xc3 };
	mu_assert_true(rz_io_write_at(core->io, 0x1020, clobber_bp, sizeof(clobber_bp)), "write clobber_bp");
	RzAnalysisFunction *f_clob = rz_analysis_create_function(core->analysis, "clobber_bp", 0x1020, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(f_clob, "create clobber_bp");
	rz_analysis_fcn(core->analysis, f_clob, 0x1020, sizeof(clobber_bp), RZ_ANALYSIS_XREF_TYPE_NULL);
	mu_assert_false(f_clob->bp_frame, "bp-clobbering function clears bp_frame inline");
	rz_analysis_function_check_bp_use(f_clob);
	mu_assert_false(f_clob->bp_frame, "bp_frame stays false after check_bp_use");

	// Overlapped instruction belonging to a subsequent function must not clobber bp_frame
	// 0x1040: push rbp; mov rbp, rsp; nop; nop | 0x1046: xor ebp, ebp; ret
	const ut8 fall_into_other[] = { 0x55, 0x48, 0x89, 0xe5, 0x90, 0x90, 0x31, 0xed, 0xc3 };
	mu_assert_true(rz_io_write_at(core->io, 0x1040, fall_into_other, sizeof(fall_into_other)), "write fall_into_other");
	RzAnalysisFunction *f_other = rz_analysis_create_function(core->analysis, "other_clob", 0x1046, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(f_other, "create other_clob");
	rz_analysis_fcn(core->analysis, f_other, 0x1046, 3, RZ_ANALYSIS_XREF_TYPE_NULL);
	RzAnalysisFunction *f_fall = rz_analysis_create_function(core->analysis, "fall_bp", 0x1040, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(f_fall, "create fall_bp");
	rz_analysis_fcn(core->analysis, f_fall, 0x1040, sizeof(fall_into_other), RZ_ANALYSIS_XREF_TYPE_NULL);
	mu_assert_true(f_fall->bp_frame, "overlapped xor ebp, ebp does not clear caller bp_frame");
	rz_analysis_function_check_bp_use(f_fall);
	mu_assert_true(f_fall->bp_frame, "bp_frame stays true after check_bp_use");

	// ucomisd xmm0, xmm0 (66 0f 2e c0) must populate SIMD|CMP and operands without MASK_ESIL
	const ut8 ucomisd_xmm0[] = { 0x66, 0x0f, 0x2e, 0xc0 };
	RzAnalysisOp op = { 0 };
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(core->analysis, &op, 0x1050, ucomisd_xmm0, sizeof(ucomisd_xmm0), RZ_ANALYSIS_OP_MASK_VAL), 4, "decode ucomisd xmm0");
	mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_SIMD | RZ_ANALYSIS_OP_TYPE_CMP, "ucomisd type set without MASK_ESIL");
	mu_assert_notnull(op.src[0], "ucomisd src[0] populated without MASK_ESIL");
	rz_analysis_op_fini(&op);

	// 0x1060: push rbp; mov rbp, rsp; imul rbp, rax; pop rbp; ret -> clobbers BP
	const ut8 imul_clobber[] = { 0x55, 0x48, 0x89, 0xe5, 0x48, 0x0f, 0xaf, 0xe8, 0x5d, 0xc3 };
	mu_assert_true(rz_io_write_at(core->io, 0x1060, imul_clobber, sizeof(imul_clobber)), "write imul_clobber");
	RzAnalysisFunction *f_imul = rz_analysis_create_function(core->analysis, "imul_clobber", 0x1060, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(f_imul, "create imul_clobber");
	rz_analysis_fcn(core->analysis, f_imul, 0x1060, sizeof(imul_clobber), RZ_ANALYSIS_XREF_TYPE_NULL);
	mu_assert_false(f_imul->bp_frame, "2-operand imul rbp, rax clears bp_frame");

	// 0x1070: push rbp; mov rbp, rsp; mul rbp; div rbp; pop rbp; ret -> 1-op mul/div only reads rbp
	const ut8 mul_div_read[] = { 0x55, 0x48, 0x89, 0xe5, 0x48, 0xf7, 0xe5, 0x48, 0xf7, 0xf5, 0x5d, 0xc3 };
	mu_assert_true(rz_io_write_at(core->io, 0x1070, mul_div_read, sizeof(mul_div_read)), "write mul_div_read");
	RzAnalysisFunction *f_muldiv = rz_analysis_create_function(core->analysis, "mul_div_read", 0x1070, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(f_muldiv, "create mul_div_read");
	rz_analysis_fcn(core->analysis, f_muldiv, 0x1070, sizeof(mul_div_read), RZ_ANALYSIS_XREF_TYPE_NULL);
	mu_assert_true(f_muldiv->bp_frame, "1-operand mul/div rbp preserves bp_frame");

	// 0x1080: push rbp; mov rbp, rsp; movbe rbp, [rdi]; pop rbp; ret -> clobbers BP
	const ut8 movbe_clobber[] = { 0x55, 0x48, 0x89, 0xe5, 0x48, 0x0f, 0x38, 0xf0, 0x2f, 0x5d, 0xc3 };
	mu_assert_true(rz_io_write_at(core->io, 0x1080, movbe_clobber, sizeof(movbe_clobber)), "write movbe_clobber");
	RzAnalysisFunction *f_movbe = rz_analysis_create_function(core->analysis, "movbe_clobber", 0x1080, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(f_movbe, "create movbe_clobber");
	rz_analysis_fcn(core->analysis, f_movbe, 0x1080, sizeof(movbe_clobber), RZ_ANALYSIS_XREF_TYPE_NULL);
	mu_assert_false(f_movbe->bp_frame, "movbe rbp, [rdi] clears bp_frame");

	// 0x10a0: stack variable accesses via movbe (write), imul, div, mul under lazy ESIL
	const ut8 stack_ops[] = {
		0x55, // push rbp
		0x48,
		0x89,
		0xe5, // mov rbp, rsp
		0x48,
		0x83,
		0xec,
		0x20, // sub rsp, 0x20
		0x0f,
		0x38,
		0xf1,
		0x45,
		0xf8, // movbe [rbp - 8], eax
		0x0f,
		0xaf,
		0x45,
		0xf0, // imul eax, [rbp - 0x10]
		0xf7,
		0x75,
		0xe8, // div dword [rbp - 0x18]
		0xf7,
		0x65,
		0xe4, // mul dword [rbp - 0x1c]
		0xc9, // leave
		0xc3, // ret
	};
	mu_assert_true(rz_io_write_at(core->io, 0x10a0, stack_ops, sizeof(stack_ops)), "write stack_ops");
	RzAnalysisFunction *f_vars = rz_analysis_create_function(core->analysis, "stack_ops", 0x10a0, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(f_vars, "create stack_ops");
	rz_analysis_fcn(core->analysis, f_vars, 0x10a0, sizeof(stack_ops), RZ_ANALYSIS_XREF_TYPE_NULL);
	mu_assert_true(f_vars->bp_frame, "stack_ops keeps bp_frame");
	RzAnalysisVar *v_movbe = rz_analysis_function_get_stack_var_at(f_vars, -8 - f_vars->bp_off);
	mu_assert_notnull(v_movbe, "movbe [rbp-8], eax recovers stack var");
	RzAnalysisVarAccess *acc = rz_analysis_var_get_access_at(v_movbe, 0x10a8);
	mu_assert_notnull(acc, "movbe write access recorded");
	mu_assert_true((acc->type & RZ_ANALYSIS_VAR_ACCESS_TYPE_WRITE) != 0, "movbe records WRITE access");
	mu_assert_notnull(rz_analysis_function_get_stack_var_at(f_vars, -0x10 - f_vars->bp_off), "imul [rbp-0x10] recovers stack var");
	mu_assert_notnull(rz_analysis_function_get_stack_var_at(f_vars, -0x18 - f_vars->bp_off), "div [rbp-0x18] recovers stack var");
	mu_assert_notnull(rz_analysis_function_get_stack_var_at(f_vars, -0x1c - f_vars->bp_off), "mul [rbp-0x1c] recovers stack var");

	// rz_analysis_function_add_block() must invalidate bp_checked so new clobbering BBs are checked
	const ut8 extra_clobber[] = { 0x48, 0x89, 0xc5, 0xc3 }; // mov rbp, rax; ret
	mu_assert_true(rz_io_write_at(core->io, 0x10d0, extra_clobber, sizeof(extra_clobber)), "write extra_clobber");
	RzAnalysisBlock *extra_bb = rz_analysis_create_block(core->analysis, 0x10d0, sizeof(extra_clobber));
	mu_assert_notnull(extra_bb, "create extra_bb");
	mu_assert_true(f_keep->bp_checked, "f_keep initially bp_checked");
	rz_analysis_function_add_block(f_keep, extra_bb);
	rz_analysis_block_unref(extra_bb);
	mu_assert_false(f_keep->bp_checked, "add_block resets bp_checked");
	rz_analysis_function_check_bp_use(f_keep);
	mu_assert_false(f_keep->bp_frame, "check_bp_use detects clobber in manually added block");

	// skip_hp() on mov rbp, rbp must reset bp_checked and preserve bp_frame
	rz_config_set_b(core->config, "analysis.hpskip", true);
	const ut8 hp_bp[] = { 0x48, 0x89, 0xed, 0x55, 0x48, 0x89, 0xe5, 0x5d, 0xc3 };
	mu_assert_true(rz_io_write_at(core->io, 0x10e0, hp_bp, sizeof(hp_bp)), "write hp_bp");
	RzAnalysisFunction *f_hp = rz_analysis_create_function(core->analysis, "hp_bp", 0x10e0, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(f_hp, "create hp_bp");
	rz_analysis_fcn(core->analysis, f_hp, 0x10e0, sizeof(hp_bp), RZ_ANALYSIS_XREF_TYPE_NULL);
	mu_assert_eq(f_hp->addr, 0x10e3, "skip_hp skipped mov rbp, rbp");
	mu_assert_false(f_hp->bp_checked, "skip_hp resets bp_checked");
	rz_analysis_function_check_bp_use(f_hp);
	mu_assert_true(f_hp->bp_frame, "skipped mov rbp, rbp does not clear bp_frame");

	rz_core_free(core);
	mu_end;
}

bool test_rz_analysis_function_lazy_hashtables(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "analysis");
	mu_assert_true(rz_analysis_use(analysis, "x86"), "use x86");
	mu_assert_true(rz_analysis_set_bits(analysis, 64), "64-bit");

	RzAnalysisFunction *f = rz_analysis_create_function(analysis, "lazy_fcn", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(f, "function");
	mu_assert_null(f->inst_vars, "inst_vars starts NULL");
	mu_assert_null(f->labels, "labels starts NULL");
	mu_assert_null(f->label_addrs, "label_addrs starts NULL");

	mu_assert_eq(rz_analysis_function_get_label(f, "missing"), UT64_MAX, "get missing label");
	mu_assert_null(rz_analysis_function_get_label_at(f, 0x1000), "get missing label_at");
	mu_assert_false(rz_analysis_function_delete_label(f, "missing"), "delete missing label");
	mu_assert_false(rz_analysis_function_delete_label_at(f, 0x1000), "delete missing label_at");
	mu_assert_null(rz_analysis_function_get_vars_used_at(f, 0x1000), "get vars_used_at empty");
	mu_assert_true(rz_analysis_function_relocate(f, 0x2000), "relocate with NULL tables");
	mu_assert_null(f->inst_vars, "inst_vars still NULL after empty relocate");
	mu_assert_null(f->labels, "labels still NULL");
	mu_assert_null(f->label_addrs, "label_addrs still NULL");

	mu_assert_true(rz_analysis_function_set_label(f, "lbl", 0x2004), "set label");
	mu_assert_notnull(f->labels, "labels allocated on insert");
	mu_assert_notnull(f->label_addrs, "label_addrs allocated on insert");
	mu_assert_false(rz_analysis_function_set_label(f, "lbl", 0x2008), "dup label name");
	mu_assert_false(rz_analysis_function_set_label(f, "other", 0x2004), "dup label addr");
	mu_assert_eq(rz_analysis_function_get_label(f, "lbl"), 0x2004, "get label");
	mu_assert_streq(rz_analysis_function_get_label_at(f, 0x2004), "lbl", "get label at");
	mu_assert_true(rz_analysis_function_delete_label(f, "lbl"), "delete label");
	mu_assert_eq(rz_analysis_function_get_label(f, "lbl"), UT64_MAX, "deleted label");

	RzAnalysisVarStorage stor = {
		.type = RZ_ANALYSIS_VAR_STORAGE_STACK,
		.stack_off = -8,
	};
	RzType *ty = rz_type_identifier_of_base_type_str(analysis->typedb, "int");
	RzAnalysisVar *v = rz_analysis_function_set_var(f, &stor, ty, 4, "local_8");
	rz_type_free(ty);
	mu_assert_notnull(v, "set var");
	mu_assert_null(f->inst_vars, "inst_vars stays NULL before first access");
	mu_assert_null(rz_analysis_var_get_dst_var(v), "dst var NULL without accesses");
	rz_analysis_var_remove_access_at(v, 0x2008);
	mu_assert_null(f->inst_vars, "inst_vars stays NULL after noop remove");

	rz_analysis_var_set_access(v, "rbp", 0x2008, RZ_ANALYSIS_VAR_ACCESS_TYPE_WRITE, -8);
	mu_assert_notnull(f->inst_vars, "inst_vars allocated on access");
	RzPVector *used = rz_analysis_function_get_vars_used_at(f, 0x2008);
	mu_assert_notnull(used, "used vars at 0x2008");
	mu_assert_true(rz_pvector_contains(used, v), "contains v");

	mu_assert_true(rz_analysis_function_relocate(f, 0x3000), "relocate with inst_vars");
	mu_assert_null(rz_analysis_function_get_vars_used_at(f, 0x3008), "unrelated offset stays NULL");
	used = rz_analysis_function_get_vars_used_at(f, 0x2008);
	mu_assert_notnull(used, "absolute access address preserved after relocate");
	mu_assert_true(rz_pvector_contains(used, v), "relocated contains v");

	rz_analysis_var_remove_access_at(v, 0x2008);
	used = rz_analysis_function_get_vars_used_at(f, 0x2008);
	mu_assert_true(!used || rz_pvector_empty(used), "access removed");

	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_analysis_fcn_deferred_bb_size(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x200", RZ_PERM_RWX, 0x1000);
	mu_assert_notnull(cf, "open malloc://0x200");
	rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, 0x1000, 0x200);
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	core->analysis->opt.nopskip = true;
	core->analysis->opt.bb_max_size = 16;

	ut8 img[0x200];
	memset(img, 0x90, sizeof(img));
	// Function at 0x1000: 20 nops + ret (forces artificial split at bb_max_size=16)
	img[0x14] = 0xc3;
	// Function at 0x1040: nop, nop, jz +2 (0x1046), nop, nop, ret (tests nopskip + branch)
	const ut8 f2[] = { 0x90, 0x90, 0x74, 0x02, 0x90, 0x90, 0xc3 };
	memcpy(img + 0x40, f2, sizeof(f2));
	// Function at 0x1080: nop, nop, 6 zero bytes (tests ijmp rollback)
	const ut8 f3[] = { 0x90, 0x90, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
	memcpy(img + 0x80, f3, sizeof(f3));
	mu_assert_true(rz_io_write_at(core->io, 0x1000, img, sizeof(img)), "write img");

	RzAnalysisFunction *fcn1 = rz_analysis_create_function(core->analysis, "fcn_split", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn1, "fcn1");
	// Keep nopskip disabled for fcn1 so all 20 nops stay intact.
	core->analysis->opt.nopskip = false;
	rz_analysis_fcn(core->analysis, fcn1, 0x1000, 0x40, RZ_ANALYSIS_XREF_TYPE_NULL);
	assert_invariants(core->analysis);
	mu_assert_eq(rz_analysis_function_min_addr(fcn1), 0x1000, "fcn1 min");
	mu_assert_eq(rz_analysis_function_max_addr(fcn1), 0x1015, "fcn1 max");
	RzList *in = rz_analysis_get_blocks_in(core->analysis, 0x1014);
	mu_assert_eq(rz_list_length(in), 1, "ret byte indexed in bb_tree");
	rz_list_free(in);

	core->analysis->opt.nopskip = true;
	RzAnalysisFunction *fcn2 = rz_analysis_function_new(core->analysis);
	mu_assert_notnull(fcn2, "fcn2");
	fcn2->name = rz_str_dup("fcn_nop");
	fcn2->type = RZ_ANALYSIS_FCN_TYPE_FCN;
	fcn2->addr = 0x1040;
	rz_analysis_fcn(core->analysis, fcn2, 0x1040, 0x40, RZ_ANALYSIS_XREF_TYPE_NULL);
	mu_assert_true(rz_analysis_add_function(core->analysis, fcn2), "add fcn2");
	assert_invariants(core->analysis);
	mu_assert_eq(rz_analysis_function_min_addr(fcn2), 0x1042, "fcn2 skipped leading nops");
	mu_assert_eq(rz_analysis_function_max_addr(fcn2), 0x1047, "fcn2 max");

	core->analysis->opt.nopskip = false;
	core->analysis->opt.ijmp = true;
	RzAnalysisFunction *fcn3 = rz_analysis_create_function(core->analysis, "fcn_zero", 0x1080, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn3, "fcn3");
	rz_analysis_fcn(core->analysis, fcn3, 0x1080, 0x20, RZ_ANALYSIS_XREF_TYPE_NULL);
	assert_invariants(core->analysis);
	mu_assert_eq(rz_analysis_function_max_addr(fcn3), 0x1082, "fcn3 trimmed trailing add [rax], al");

	rz_core_free(core);
	mu_end;
}

bool test_rz_analysis_fcn_next_bb_cache(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzAnalysis *a = core->analysis;
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x200", RZ_PERM_RWX, 0x1000);
	mu_assert_notnull(cf, "open malloc://0x200");
	rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, 0x1000, 0x200);
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	a->opt.nopskip = false;
	a->opt.jmpmid = true;

	ut8 img[0x200];
	memset(img, 0x90, sizeof(img));
	// 0x1000: 4 nops + ret (0x1004 pre-existing block)
	img[0x04] = 0xc3;
	// 0x1020: mov eax, 0x90909090 (5 bytes); nop (0x1025); ret (0x1026)
	const ut8 ov[] = { 0xb8, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3 };
	memcpy(img + 0x20, ov, sizeof(ov));
	mu_assert_true(rz_io_write_at(core->io, 0x1000, img, sizeof(img)), "write img");

	RzAnalysisFunction *f_tail = rz_analysis_create_function(a, "f_tail", 0x1004, RZ_ANALYSIS_FCN_TYPE_FCN);
	rz_analysis_fcn(a, f_tail, 0x1004, 0x10, RZ_ANALYSIS_XREF_TYPE_NULL);
	RzAnalysisFunction *f_head = rz_analysis_create_function(a, "f_head", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	rz_analysis_fcn(a, f_head, 0x1000, 0x10, RZ_ANALYSIS_XREF_TYPE_NULL);
	RzAnalysisBlock *bh = rz_analysis_get_block_at(a, 0x1000);
	mu_assert_notnull(bh, "head bb");
	mu_assert_eq(bh->size, 4, "head bb stops at existing tail bb");
	mu_assert_eq(bh->jump, 0x1004, "head bb jumps to tail bb");

	// Mid-instruction overlap: f_mid starts at 0x1022 inside 5-byte mov at 0x1020
	// and re-aligns at 0x1025, which must split the 0x1020 block.
	RzAnalysisFunction *f_outer = rz_analysis_create_function(a, "f_outer", 0x1020, RZ_ANALYSIS_FCN_TYPE_FCN);
	rz_analysis_fcn(a, f_outer, 0x1020, 0x10, RZ_ANALYSIS_XREF_TYPE_NULL);
	RzAnalysisFunction *f_mid = rz_analysis_create_function(a, "f_mid", 0x1022, RZ_ANALYSIS_FCN_TYPE_FCN);
	rz_analysis_fcn(a, f_mid, 0x1022, 0x10, RZ_ANALYSIS_XREF_TYPE_NULL);
	RzAnalysisBlock *bo = rz_analysis_get_block_at(a, 0x1020);
	RzAnalysisBlock *bm = rz_analysis_get_block_at(a, 0x1022);
	RzAnalysisBlock *bs = rz_analysis_get_block_at(a, 0x1025);
	mu_assert_notnull(bo, "outer bb");
	mu_assert_notnull(bm, "mid bb");
	mu_assert_notnull(bs, "split bb at 0x1025");
	mu_assert_eq(bo->size, 5, "outer split before 0x1025");
	mu_assert_eq(bm->size, 3, "mid stops at 0x1025");
	mu_assert_eq(bm->jump, 0x1025, "mid jumps to split bb");
	mu_assert_eq(bs->size, 2, "split tail covers nop + ret");
	assert_invariants(a);

	rz_core_free(core);
	mu_end;
}

static bool test_rz_analysis_fcn_nopskip_ht_addr_sync(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	rz_config_set_b(core->config, "analysis.nopskip", true);

	RzIODesc *desc = rz_io_open_at(core->io, "malloc://0x100", RZ_PERM_RWX, 0, 0x1000, NULL);
	mu_assert_notnull(desc, "open malloc buffer");
	const ut8 code[] = { 0x90, 0x90, 0xc3 }; // nop; nop; ret
	rz_io_write_at(core->io, 0x1000, code, sizeof(code));
	rz_io_write_at(core->io, 0x1020, code, sizeof(code));
	rz_io_write_at(core->io, 0x1040, code, sizeof(code));

	// Registered function: nopskip advances fcn->addr and updates ht_addr_fun.
	RzAnalysisFunction *f1 = rz_analysis_create_function(core->analysis, "f_nop", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(f1, "create f_nop");
	rz_analysis_fcn(core->analysis, f1, 0x1000, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	mu_assert_eq(f1->addr, 0x1002, "f_nop skipped leading nops");
	mu_assert_null(rz_analysis_get_function_at(core->analysis, 0x1000), "old ht_addr_fun key removed");
	mu_assert_ptreq(rz_analysis_get_function_at(core->analysis, 0x1002), f1, "new ht_addr_fun key points to f_nop");

	// Collision with existing function at next byte: abort relocation and keep ht_addr_fun consistent.
	RzAnalysisFunction *blocker = rz_analysis_create_function(core->analysis, "f_block", 0x1021, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(blocker, "create blocker");
	RzAnalysisFunction *f2 = rz_analysis_create_function(core->analysis, "f_col", 0x1020, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(f2, "create f_col");
	rz_analysis_fcn(core->analysis, f2, 0x1020, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	mu_assert_eq(f2->addr, 0x1020, "f_col kept addr on collision");
	mu_assert_ptreq(rz_analysis_get_function_at(core->analysis, 0x1020), f2, "f_col still indexed at 0x1020");
	mu_assert_ptreq(rz_analysis_get_function_at(core->analysis, 0x1021), blocker, "blocker preserved at 0x1021");

	// Unregistered function: advances fcn->addr without inserting into ht_addr_fun.
	RzAnalysisFunction *f3 = rz_analysis_function_new(core->analysis);
	mu_assert_notnull(f3, "new f3");
	f3->addr = 0x1040;
	f3->name = rz_str_dup("f_unreg");
	f3->bits = 64;
	rz_analysis_fcn(core->analysis, f3, 0x1040, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	mu_assert_eq(f3->addr, 0x1042, "unregistered f3 skipped leading nops");
	mu_assert_null(rz_analysis_get_function_at(core->analysis, 0x1042), "unregistered f3 not inserted into ht_addr_fun");
	mu_assert_true(rz_analysis_add_function(core->analysis, f3), "add unregistered f3 after analysis");
	mu_assert_ptreq(rz_analysis_get_function_at(core->analysis, 0x1042), f3, "f3 indexed after add");

	rz_core_free(core);
	mu_end;
}

bool test_delta_jmptbl_scan_cache(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x200", RZ_PERM_RWX, 0x1000);
	mu_assert_notnull(cf, "open malloc://0x200");
	rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, 0x1000, 0x200);
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	core->analysis->opt.jmptbl = true;

	// Case 1: sliding window extension across two leading LEAs before a valid delta switch.
	ut8 img[0x200];
	memset(img, 0x90, sizeof(img));
	// 0x1000: cmp ecx, 2; ja 0x105c
	// 0x1005: lea r8, [rip + 0] (jmp rdx at 0x1056 is outside its 56-byte window)
	// 0x1034: lea r9, [rip + 0] (reuses cached prefix, resumes scan, reaches jmp rdx)
	// 0x1045: lea rax, [rip + 0x34] -> 0x1080
	const ut8 head[] = {
		0x83, 0xf9, 0x02,
		0x77, 0x57,
		0x4c, 0x8d, 0x05, 0x00, 0x00, 0x00, 0x00
	};
	const ut8 mid_lea[] = { 0x4c, 0x8d, 0x0d, 0x00, 0x00, 0x00, 0x00 };
	const ut8 sw[] = {
		0x48, 0x8d, 0x05, 0x34, 0x00, 0x00, 0x00,
		0x48, 0x8d, 0x14, 0x88,
		0x48, 0x63, 0x12,
		0x48, 0x01, 0xc2,
		0xff, 0xe2
	};
	memcpy(img + 0x00, head, sizeof(head));
	memcpy(img + 0x34, mid_lea, sizeof(mid_lea));
	memcpy(img + 0x45, sw, sizeof(sw));
	img[0x5c] = 0xc3;
	rz_write_at_le32(img, 0x40, 0x80);
	rz_write_at_le32(img, 0x44, 0x84);
	rz_write_at_le32(img, 0x48, 0x88);
	img[0xc0] = 0xc3;
	img[0xc4] = 0xc3;
	img[0xc8] = 0xc3;
	mu_assert_true(rz_io_write_at(core->io, 0x1000, img, sizeof(img)), "write sliding switch");

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "fcn_slide", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "create fcn_slide");
	rz_analysis_fcn(core->analysis, fcn, 0x1000, sizeof(img), RZ_ANALYSIS_XREF_TYPE_NULL);
	RzAnalysisBlock *dispatch = rz_analysis_get_block_at(core->analysis, 0x1005);
	mu_assert_notnull(dispatch, "dispatch block exists");
	mu_assert_notnull(dispatch->switch_op, "sliding cache must not hide later delta switch");
	mu_assert_eq(rz_pvector_len(dispatch->switch_op->cases), 3, "expected 3 cases");

	// Case 2: two LEAs before a JMP terminator, followed by a valid delta switch at 0x1120.
	// 0x1100: lea r8, [rip + 0]; lea r9, [rip + 0]; jmp 0x1120
	// 0x1120: cmp ecx, 2; ja 0x113c; lea rax, [rip + 0x34] -> 0x1160; ...; jmp rdx
	const ut8 term_prefix[] = {
		0x4c, 0x8d, 0x05, 0x00, 0x00, 0x00, 0x00,
		0x4c, 0x8d, 0x0d, 0x00, 0x00, 0x00, 0x00,
		0xeb, 0x10
	};
	const ut8 cmp_ja[] = { 0x83, 0xf9, 0x02, 0x77, 0x17 };
	mu_assert_true(rz_io_write_at(core->io, 0x1100, term_prefix, sizeof(term_prefix)), "write term prefix");
	mu_assert_true(rz_io_write_at(core->io, 0x1120, cmp_ja, sizeof(cmp_ja)), "write cmp_ja");
	mu_assert_true(rz_io_write_at(core->io, 0x1125, sw, sizeof(sw)), "write sw2");
	ut8 ret_b = 0xc3;
	mu_assert_true(rz_io_write_at(core->io, 0x113c, &ret_b, 1), "write ret");
	ut8 tbl2[12];
	rz_write_le32(tbl2 + 0, 0x40);
	rz_write_le32(tbl2 + 4, 0x44);
	rz_write_le32(tbl2 + 8, 0x48);
	mu_assert_true(rz_io_write_at(core->io, 0x1160, tbl2, sizeof(tbl2)), "write tbl2");
	mu_assert_true(rz_io_write_at(core->io, 0x11a0, &ret_b, 1), "write case0");
	mu_assert_true(rz_io_write_at(core->io, 0x11a4, &ret_b, 1), "write case1");
	mu_assert_true(rz_io_write_at(core->io, 0x11a8, &ret_b, 1), "write case2");

	RzAnalysisFunction *fcn2 = rz_analysis_create_function(core->analysis, "fcn_term", 0x1100, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn2, "create fcn_term");
	rz_analysis_fcn(core->analysis, fcn2, 0x1100, 0x100, RZ_ANALYSIS_XREF_TYPE_NULL);
	RzAnalysisBlock *dispatch2 = rz_analysis_get_block_at(core->analysis, 0x1125);
	mu_assert_notnull(dispatch2, "dispatch2 block exists");
	mu_assert_notnull(dispatch2->switch_op, "terminated cache must not hide switch after jmp");
	mu_assert_eq(rz_pvector_len(dispatch2->switch_op->cases), 3, "expected 3 cases in fcn_term");

	rz_core_free(core);
	mu_end;
}

static bool test_golang_cc_skips_libc_clone_type(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "analysis");
	rz_analysis_use(analysis, "x86");
	rz_analysis_set_bits(analysis, 64);

	// Register a C libc-style `main` prototype (cc == NULL).
	RzCallable *c_main = rz_type_func_new(analysis->typedb, "main", NULL);
	mu_assert_notnull(c_main, "c_main callable");
	RzType *ret_int = rz_type_identifier_of_base_type_str(analysis->typedb, "int");
	c_main->ret = ret_int;
	RzType *arg0_t = rz_type_identifier_of_base_type_str(analysis->typedb, "int");
	rz_type_callable_arg_add(c_main, rz_type_callable_arg_new(analysis->typedb, "argc", arg0_t));
	mu_assert_true(rz_type_func_update(analysis->typedb, c_main), "save c_main");

	// Non-Go function named `main` still clones C prototype and formats C signature.
	RzAnalysisFunction *f_c = rz_analysis_create_function(analysis, "main", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(f_c, "f_c");
	f_c->cc = rz_str_constpool_get(&analysis->constpool, "amd64");
	RzCallable *derived_c = rz_analysis_function_derive_type(analysis, f_c);
	mu_assert_notnull(derived_c, "C main derives from libc main prototype");
	mu_assert_eq(rz_pvector_len(derived_c->args), 1, "C main cloned 1 arg");
	rz_type_callable_free(derived_c);
	char *sig_c = rz_analysis_fcn_format_sig(analysis, f_c, NULL, NULL, NULL, NULL, NULL);
	mu_assert_notnull(sig_c, "C main signature formatted");
	mu_assert_notnull(strstr(sig_c, "argc"), "C main signature includes argc");
	free(sig_c);

	// Go register-ABI and ABI0 functions named `main` must NOT clone or format C prototype.
	f_c->cc = rz_str_constpool_get(&analysis->constpool, "golang");
	RzCallable *derived_go = rz_analysis_function_derive_type(analysis, f_c);
	mu_assert_notnull(derived_go, "golang main derives fresh callable");
	mu_assert_eq(rz_pvector_len(derived_go->args), 0, "golang main does not inherit C main args");
	rz_type_callable_free(derived_go);
	char *sig_go = rz_analysis_fcn_format_sig(analysis, f_c, NULL, NULL, NULL, NULL, NULL);
	mu_assert_streq_free(sig_go, "main();", "golang main signature skips C main prototype");

	f_c->cc = rz_str_constpool_get(&analysis->constpool, "golang_abi0");
	RzCallable *derived_abi0 = rz_analysis_function_derive_type(analysis, f_c);
	mu_assert_notnull(derived_abi0, "golang_abi0 main derives fresh callable");
	mu_assert_eq(rz_pvector_len(derived_abi0->args), 0, "golang_abi0 main does not inherit C main args");
	rz_type_callable_free(derived_abi0);

	// Register stack-only and register CCs to verify extract_vars / extract_rarg
	// do not pull C libc `main(int argc)` names/types onto Go functions.
	mu_assert_true(rz_analysis_cc_set(analysis, "rax amd64(rdi, rsi, rdx, rcx, r8, r9, stack)"), "amd64 cc");
	mu_assert_true(rz_analysis_cc_set(analysis, "rax golang(rax, rbx, rcx, rdi, rsi, stack)"), "golang cc");
	mu_assert_true(rz_analysis_cc_set(analysis, "stack golang_abi0(stack)"), "golang_abi0 cc");
	mu_assert_true(rz_analysis_cc_set(analysis, "rax stack_c(stack)"), "stack_c cc");

	// Stack arg at [rsp + 0x8] (`mov rax, [rsp + 0x8]`): non-Go stack CC gets `argc`, Go gets `arg_8h`.
	const ut8 load_sp8[] = { 0x48, 0x8b, 0x44, 0x24, 0x08 };
	RzAnalysisOp op;
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x1000, load_sp8, sizeof(load_sp8),
			     RZ_ANALYSIS_OP_MASK_VAL | RZ_ANALYSIS_OP_MASK_ESIL),
		(int)sizeof(load_sp8), "decode mov rax, [rsp + 8]");

	f_c->cc = rz_str_constpool_get(&analysis->constpool, "stack_c");
	rz_analysis_extract_vars(analysis, f_c, &op, 0);
	RzAnalysisVar *c_svar = rz_analysis_function_get_stack_var_at(f_c, 0x8);
	mu_assert_notnull(c_svar, "non-Go main stack arg created");
	mu_assert_streq(c_svar->name, "argc", "non-Go main stack arg gets C argc name");
	rz_analysis_function_delete_all_vars(f_c);

	f_c->cc = rz_str_constpool_get(&analysis->constpool, "golang_abi0");
	rz_analysis_extract_vars(analysis, f_c, &op, 0);
	RzAnalysisVar *go_svar = rz_analysis_function_get_stack_var_at(f_c, 0x8);
	mu_assert_notnull(go_svar, "golang_abi0 main stack arg created");
	mu_assert_streq(go_svar->name, "arg_8h", "golang_abi0 main skips C argc name");
	rz_analysis_function_delete_all_vars(f_c);
	rz_analysis_op_fini(&op);

	// Register arg extraction: non-Go amd64 gets `argc` @ rdi, Go gets `arg1` @ rax.
	const ut8 mov_rcx_rdi[] = { 0x48, 0x89, 0xf9 };
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x1008, mov_rcx_rdi, sizeof(mov_rcx_rdi),
			     RZ_ANALYSIS_OP_MASK_VAL | RZ_ANALYSIS_OP_MASK_ESIL),
		(int)sizeof(mov_rcx_rdi), "decode mov rcx, rdi");
	f_c->cc = rz_str_constpool_get(&analysis->constpool, "amd64");
	int reg_set[16] = { 0 };
	int rarg_count = 0;
	rz_analysis_extract_rarg(analysis, &op, f_c, reg_set, &rarg_count);
	RzAnalysisVar *c_rvar = rz_analysis_function_get_reg_var_at(f_c, "rdi");
	mu_assert_notnull(c_rvar, "non-Go main reg arg created");
	mu_assert_streq(c_rvar->name, "argc", "non-Go main reg arg gets C argc name");
	rz_analysis_function_delete_all_vars(f_c);
	rz_analysis_op_fini(&op);

	const ut8 mov_rcx_rax[] = { 0x48, 0x89, 0xc1 };
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x1010, mov_rcx_rax, sizeof(mov_rcx_rax),
			     RZ_ANALYSIS_OP_MASK_VAL | RZ_ANALYSIS_OP_MASK_ESIL),
		(int)sizeof(mov_rcx_rax), "decode mov rcx, rax");
	f_c->cc = rz_str_constpool_get(&analysis->constpool, "golang");
	memset(reg_set, 0, sizeof(reg_set));
	rarg_count = 0;
	rz_analysis_extract_rarg(analysis, &op, f_c, reg_set, &rarg_count);
	RzAnalysisVar *go_rvar = rz_analysis_function_get_reg_var_at(f_c, "rax");
	mu_assert_notnull(go_rvar, "golang main reg arg created");
	mu_assert_streq(go_rvar->name, "arg1", "golang main reg arg skips C argc name");
	rz_analysis_function_delete_all_vars(f_c);
	rz_analysis_op_fini(&op);

	// Explicit sym.go.* callable registered in typedb is still cloned.
	RzCallable *go_helper = rz_type_func_new(analysis->typedb, "sym.go.main.helper", NULL);
	mu_assert_notnull(go_helper, "go_helper");
	RzType *helper_arg0_t = rz_type_identifier_of_base_type_str(analysis->typedb, "int");
	rz_type_callable_arg_add(go_helper, rz_type_callable_arg_new(analysis->typedb, "x", helper_arg0_t));
	mu_assert_true(rz_type_func_update(analysis->typedb, go_helper), "save go_helper");
	RzAnalysisFunction *f_go = rz_analysis_create_function(analysis, "sym.go.main.helper", 0x2000, RZ_ANALYSIS_FCN_TYPE_SYM);
	mu_assert_notnull(f_go, "f_go");
	f_go->cc = rz_str_constpool_get(&analysis->constpool, "golang");
	RzCallable *cloned_go = rz_analysis_function_derive_type(analysis, f_go);
	mu_assert_notnull(cloned_go, "explicit sym.go.* callable still clones");
	mu_assert_eq(rz_pvector_len(cloned_go->args), 1, "explicit sym.go.* callable keeps its args");
	rz_type_callable_free(cloned_go);

	rz_analysis_free(analysis);
	mu_end;
}

bool test_delta_jmptbl_info_cmp_cjmp_no_leak(void) {
	/*
	 * 0x1000: lea rax, [rip + 0x20]
	 * 0x1007: cmp edi, 3
	 * 0x100a: ja 0x1020
	 * 0x100c: movsxd rcx, dword [rax + rdi*4]
	 * 0x1010: add rcx, rax
	 * 0x1013: jmp rcx
	 */
	const ut8 code[] = {
		0x48, 0x8d, 0x05, 0x20, 0x00, 0x00, 0x00,
		0x83, 0xff, 0x03,
		0x77, 0x14,
		0x48, 0x63, 0x0c, 0xb8,
		0x48, 0x01, 0xc1,
		0xff, 0xe1
	};
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	RzCoreFile *fh = rz_core_file_open(core, "malloc://0x100", RZ_PERM_RWX, 0x1000);
	mu_assert_notnull(fh, "file");
	rz_io_map_add(core->io, fh->fd, RZ_PERM_RWX, 0, 0x1000, 0x100);
	mu_assert_true(rz_io_write_at(core->io, 0x1000, code, sizeof(code)), "write code");

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "test_delta", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "fcn");

	RzAnalysisJmpTableParams params = { 0 };
	bool ok = rz_analysis_get_delta_jmptbl_info(core->analysis, fcn, 0x1013, 0x1000, &params);
	mu_assert_true(ok, "delta jmptbl info parsed");
	mu_assert_eq(params.table_count, 4, "cmp edi, 3 -> 4 cases");
	mu_assert_eq(params.default_case, 0x1020, "ja target recorded as default_case");

	rz_core_free(core);
	mu_end;
}

bool test_jmptbl_rejects_nonexec_targets(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzCoreFile *cf_code = rz_core_file_open(core, "malloc://0x100", RZ_PERM_RWX, 0x1000);
	mu_assert_notnull(cf_code, "code file");
	RzIOMap *code_map = rz_io_map_add(core->io, cf_code->fd, RZ_PERM_RX, 0, 0x1000, 0x100);
	mu_assert_notnull(code_map, "code map");

	RzCoreFile *cf_ro = rz_core_file_open(core, "malloc://0x100", RZ_PERM_RW, 0x3000);
	mu_assert_notnull(cf_ro, "ro file");
	RzIOMap *ro_map = rz_io_map_add(core->io, cf_ro->fd, RZ_PERM_RW, 0, 0x3000, 0x100);
	mu_assert_notnull(ro_map, "ro map");

	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);

	ut8 ro_tbl[12] = { 0 };
	/* Deltas relative to 0x3000 that land inside non-executable 0x3000..0x3100 */
	rz_write_at_le32(ro_tbl, (ut32)0x20, 0);
	rz_write_at_le32(ro_tbl, (ut32)0x40, 4);
	rz_write_at_le32(ro_tbl, (ut32)0x60, 8);
	mu_assert_true(rz_io_write_at(core->io, 0x3000, ro_tbl, sizeof(ro_tbl)), "write ro table");

	RzAnalysisFunction *fcn = rz_analysis_create_function(
		core->analysis, "fcn_nonexec", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "fcn");
	RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, 0x1000, 16);
	mu_assert_notnull(bb, "bb");
	rz_analysis_function_add_block(fcn, bb);

	RzVector tasks;
	rz_vector_init(&tasks, sizeof(RzAnalysisTaskItem), NULL, NULL);
	RzAnalysisJmpTableParams params = {
		.jmp_address = 0x100e,
		.jmptbl_loc = 0x3000,
		.jmptbl_off = 0x3000,
		.entry_size = 4,
		.table_count = 3,
		.tasks = &tasks,
		.relative = true,
	};
	mu_assert_true(rz_analysis_walkthrough_jmptbl(core->analysis, fcn, bb, &params), "walkthrough runs");
	mu_assert_eq(rz_vector_len(&tasks), 0, "non-executable .rdata targets must not be queued");
	mu_assert_null(bb->switch_op, "non-executable targets must not create switch_op");

	/* Now write valid executable deltas (0x1040 - 0x3000 = -0x1fc0, etc.) and confirm acceptance */
	rz_write_at_le32(ro_tbl, (ut32)(st32)(0x1040 - 0x3000), 0);
	rz_write_at_le32(ro_tbl, (ut32)(st32)(0x1050 - 0x3000), 4);
	rz_write_at_le32(ro_tbl, (ut32)(st32)(0x1060 - 0x3000), 8);
	mu_assert_true(rz_io_write_at(core->io, 0x3000, ro_tbl, sizeof(ro_tbl)), "write valid deltas");
	mu_assert_true(rz_analysis_walkthrough_jmptbl(core->analysis, fcn, bb, &params), "valid walkthrough runs");
	mu_assert_eq(rz_vector_len(&tasks), 3, "executable targets queued");
	mu_assert_notnull(bb->switch_op, "executable targets create switch_op");
	mu_assert_eq(rz_pvector_len(bb->switch_op->cases), 3, "3 executable cases added");

	rz_vector_fini(&tasks);
	rz_analysis_block_unref(bb);
	rz_core_free(core);
	mu_end;
}

bool test_jmptbl_rejects_unscaled_sib_and_bare_lea(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x200", RZ_PERM_RWX, 0x1000);
	mu_assert_notnull(cf, "open malloc://0x200");
	rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, 0x1000, 0x200);
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	core->analysis->opt.jmptbl = true;

	ut8 img[0x200];
	memset(img, 0x90, sizeof(img));
	/* Case 1 (0x1000): lea r14, [rip + 0x39] (-> 0x1040 in .text);
	 *                  movsxd rcx, dword [r14 + r11*1]; add rcx, r9; jmp rcx
	 * Unscaled SIB (scale == 1) must NOT trigger movdisp with entry_size == 1,
	 * and a trailing unrelated lea r12, [rip + 0x28]; jmp rcx with no load after it
	 * must NOT trigger is_delta_pointer_table(). */
	const ut8 code[] = {
		0x4c, 0x8d, 0x35, 0x39, 0x00, 0x00, 0x00, /* 0x1000: lea r14, [0x1040] */
		0x4b, 0x63, 0x0c, 0x1e, /* 0x1007: movsxd rcx, dword [r14 + r11*1] */
		0x4c, 0x01, 0xc9, /* 0x100b: add rcx, r9 */
		0x4c, 0x8d, 0x25, 0x2b, 0x00, 0x00, 0x00, /* 0x100e: lea r12, [0x1040] */
		0xff, 0xe1 /* 0x1015: jmp rcx */
	};
	memcpy(img, code, sizeof(code));
	/* Put non-zero small code-like bytes at 0x1040 that would produce valid +byte offsets
	 * if walked as 1-byte entries, plus valid small le32 deltas if walked as 4-byte entries. */
	rz_write_at_le32(img, 0x00000040, 0x40);
	rz_write_at_le32(img, 0x00000044, 0x44);
	rz_write_at_le32(img, 0x00000048, 0x48);
	mu_assert_true(rz_io_write_at(core->io, 0x1000, img, sizeof(img)), "write synthetic code");

	RzAnalysisFunction *fcn = rz_analysis_create_function(
		core->analysis, "fcn_unscaled", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "create function");
	rz_analysis_fcn(core->analysis, fcn, 0x1000, sizeof(img), RZ_ANALYSIS_XREF_TYPE_NULL);

	RzAnalysisBlock *bb = rz_analysis_get_block_at(core->analysis, 0x1000);
	mu_assert_notnull(bb, "entry bb");
	mu_assert_null(bb->switch_op, "unscaled [r14+r11*1] must not create entry_size=1 switch_op");

	/* Case 2 (0x1080): cmp ecx, 2; ja 0x1098; lea r12, [rip - 0x4c] (-> 0x1040); jmp rcx
	 * Even with a valid cmp/ja predecessor and valid deltas at 0x1040, a bare lea
	 * followed by jmp with no memory-loading mov in between must NOT match
	 * is_delta_pointer_table(). */
	const ut8 code2[] = {
		0x83, 0xf9, 0x02, /* 0x1080: cmp ecx, 2 */
		0x77, 0x13, /* 0x1083: ja 0x1098 */
		0x4c, 0x8d, 0x25, 0xb4, 0xff, 0xff, 0xff, /* 0x1085: lea r12, [0x1040] */
		0xff, 0xe1 /* 0x108c: jmp rcx */
	};
	memcpy(img + 0x80, code2, sizeof(code2));
	img[0x98] = 0xc3;
	mu_assert_true(rz_io_write_at(core->io, 0x1000, img, sizeof(img)), "write case 2");

	RzAnalysisFunction *fcn2 = rz_analysis_create_function(
		core->analysis, "fcn_bare_lea", 0x1080, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn2, "create fcn2");
	rz_analysis_fcn(core->analysis, fcn2, 0x1080, 0x80, RZ_ANALYSIS_XREF_TYPE_NULL);

	RzAnalysisBlock *bb2 = rz_analysis_get_block_at(core->analysis, 0x1085);
	mu_assert_notnull(bb2, "bb2");
	mu_assert_null(bb2->switch_op, "bare lea without memory load must not trigger delta jmptbl");

	rz_core_free(core);
	mu_end;
}

int all_tests() {
	mu_run_test(test_fcn_bp_checked_inline);
	mu_run_test(test_rz_analysis_fcn_nopskip_ht_addr_sync);
	mu_run_test(test_golang_cc_skips_libc_clone_type);
	mu_run_test(test_rz_analysis_function_relocate);
	mu_run_test(test_rz_analysis_function_labels);
	mu_run_test(test_rz_analysis_function_lazy_hashtables);
	mu_run_test(test_ignore_prefixes);
	mu_run_test(test_remove_rz_prefixes);
	mu_run_test(test_dll_names);
	mu_run_test(test_autonames);
	mu_run_test(test_initial_underscore);
	mu_run_test(test_rz_analysis_function_set_type);
	mu_run_test(test_rz_analysis_function_set_type_str);
	mu_run_test(test_rz_analysis_function_set_cc);
	mu_run_test(test_noreturn_functions_list);
	mu_run_test(test_noreturn_golang_symbols);
	mu_run_test(test_analysis_function_rename);
	mu_run_test(test_analysis_function_force_rename);
	mu_run_test(test_rz_analysis_function_get_ret_var);
	mu_run_test(test_rz_analysis_function_get_arg_idx);
	mu_run_test(test_delta_jmptbl_validates_all_entries);
	mu_run_test(test_rz_analysis_delta_jmptbl_bounds);
	mu_run_test(test_rz_analysis_rebase);
	mu_run_test(test_rz_analysis_functions_rebase_collision_and_dups);
	mu_run_test(test_rz_core_file_reopen_empty_args);
	mu_run_test(test_rz_analysis_get_fcn_in);
	mu_run_test(test_noreturn_recurse_cycles_and_wrappers);
	mu_run_test(test_noreturn_cfg_tailcall_propagation);
	mu_run_test(test_indirect_reg_branch_resolution);
	mu_run_test(test_rz_analysis_fcn_deferred_bb_size);
	mu_run_test(test_rz_analysis_fcn_next_bb_cache);
	mu_run_test(test_delta_jmptbl_scan_cache);
	mu_run_test(test_delta_jmptbl_info_cmp_cjmp_no_leak);
	mu_run_test(test_jmptbl_rejects_nonexec_targets);
	mu_run_test(test_jmptbl_rejects_unscaled_sib_and_bare_lea);
	return tests_passed != tests_run;
}

mu_main(all_tests)
