// SPDX-FileCopyrightText: 2020 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include "analysis_private.h"

#include "minunit.h"
#include "test_sdb.h"

static Sdb *ref_db() {
	Sdb *db = sdb_new0();
	sdb_set(db, "cc.sectarian.ret", "rax");
	sdb_set(db, "cc.sectarian.arg1", "rcx");
	sdb_set(db, "cc.sectarian.arg0", "rdx");
	sdb_set(db, "cc.sectarian.argn", "stack");
	sdb_set(db, "cc.sectarian.maxargs", "2");
	sdb_set(db, "sectarian", "cc");
	return db;
}

static Sdb *ref_db_self_err() {
	Sdb *db = sdb_new0();
	sdb_set(db, "cc.sectarian.ret", "rax");
	sdb_set(db, "cc.sectarian.self", "rsi");
	sdb_set(db, "cc.sectarian.error", "rdi");
	sdb_set(db, "cc.sectarian.arg1", "rcx");
	sdb_set(db, "cc.sectarian.arg0", "rdx");
	sdb_set(db, "cc.sectarian.argn", "stack");
	sdb_set(db, "cc.sectarian.maxargs", "2");
	sdb_set(db, "sectarian", "cc");
	return db;
}

static RzAnalysis *ref_analysis() {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_cc_set(analysis, "rax sectarian(rdx, rcx, stack)");
	return analysis;
}

static RzAnalysis *ref_analysis_self_err() {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	rz_analysis_cc_set(analysis, "rax sectarian(rdx, rcx, stack)");
	rz_analysis_cc_set_self(analysis, "sectarian", "rsi");
	rz_analysis_cc_set_error(analysis, "sectarian", "rdi");
	return analysis;
}

bool test_rz_analysis_cc_set() {
	RzAnalysis *analysis = ref_analysis();
	Sdb *analysis_cc = rz_analysis_get_sdb_cc(analysis);

	Sdb *ref = ref_db();
	assert_sdb_eq(analysis_cc, ref, "set cc");
	sdb_free(ref);

	mu_assert_true(rz_analysis_cc_set(analysis, "rax empty()"), "set empty cc");
	mu_assert_eq(rz_analysis_cc_max_arg(analysis, "empty"), 0, "empty cc has no arguments");
	mu_assert_null(rz_analysis_cc_arg(analysis, "empty", 0), "empty cc has no argument register");
	mu_assert_true(rz_analysis_cc_set(analysis, "rax spaces(   )"), "set whitespace-only cc");
	mu_assert_eq(rz_analysis_cc_max_arg(analysis, "spaces"), 0, "whitespace is not an argument");
	mu_assert_true(rz_analysis_cc_set(analysis, "rax stack_only(stack)"), "set stack-only cc");
	mu_assert_eq(rz_analysis_cc_max_arg(analysis, "stack_only"), 0, "stack is not a register argument");
	mu_assert_streq(rz_analysis_cc_arg(analysis, "stack_only", 0), "stack", "stack fallback");

	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_analysis_cc_set_self_err() {
	RzAnalysis *analysis = ref_analysis_self_err();
	Sdb *analysis_cc = rz_analysis_get_sdb_cc(analysis);

	Sdb *ref = ref_db_self_err();
	assert_sdb_eq(analysis_cc, ref, "set cc");
	sdb_free(ref);

	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_analysis_cc_get() {
	RzAnalysis *analysis = ref_analysis();
	char *v = rz_analysis_cc_get(analysis, "sectarian");
	mu_assert_streq(v, "rax sectarian (rdx, rcx, stack);", "get cc");
	free(v);
	const char *vv = rz_analysis_cc_self(analysis, "sectarian");
	mu_assert_null(vv, "get self");
	vv = rz_analysis_cc_error(analysis, "sectarian");
	mu_assert_null(vv, "get error");
	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_analysis_cc_get_self_err() {
	RzAnalysis *analysis = ref_analysis_self_err();
	char *v = rz_analysis_cc_get(analysis, "sectarian");
	mu_assert_streq(v, "rax rsi.sectarian (rdx, rcx, stack) rdi;", "get cc");
	free(v);
	const char *vv = rz_analysis_cc_self(analysis, "sectarian");
	mu_assert_streq(vv, "rsi", "get self");
	vv = rz_analysis_cc_error(analysis, "sectarian");
	mu_assert_streq(vv, "rdi", "get error");
	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_analysis_cc_del() {
	RzAnalysis *analysis = ref_analysis();
	Sdb *analysis_cc = rz_analysis_get_sdb_cc(analysis);
	rz_analysis_cc_del(analysis, "sectarian");
	Sdb *ref = sdb_new0();
	assert_sdb_eq(analysis_cc, ref, "deleted");
	sdb_free(ref);
	rz_analysis_free(analysis);
	mu_end;
}

static bool test_rz_analysis_cc_args_and_long_name(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "rz_analysis_new");
	mu_assert_true(rz_analysis_cc_set(analysis,
			       "rax many(r0, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, r11, stack)"),
		"set 12-arg cc");
	mu_assert_eq(rz_analysis_cc_max_arg(analysis, "many"), 12, "max_arg");
	mu_assert_streq(rz_analysis_cc_ret(analysis, "many"), "rax", "ret");
	mu_assert_streq(rz_analysis_cc_arg(analysis, "many", 0), "r0", "arg0");
	mu_assert_streq(rz_analysis_cc_arg(analysis, "many", 9), "r9", "arg9");
	mu_assert_streq(rz_analysis_cc_arg(analysis, "many", 10), "r10", "arg10");
	mu_assert_streq(rz_analysis_cc_arg(analysis, "many", 11), "r11", "arg11");
	mu_assert_streq(rz_analysis_cc_arg(analysis, "many", 12), "stack", "argn fallback");

	// Exercise heap fallback for calling convention names longer than the stack key buffer
	char long_name[260];
	memset(long_name, 'c', sizeof(long_name) - 1);
	long_name[sizeof(long_name) - 1] = '\0';
	char *expr = rz_str_newf("rax %s(rdi, rsi, stack)", long_name);
	mu_assert_notnull(expr, "long expr");
	mu_assert_true(rz_analysis_cc_set(analysis, expr), "set long cc");
	free(expr);
	mu_assert_eq(rz_analysis_cc_max_arg(analysis, long_name), 2, "long max_arg");
	mu_assert_streq(rz_analysis_cc_ret(analysis, long_name), "rax", "long ret");
	mu_assert_streq(rz_analysis_cc_arg(analysis, long_name, 0), "rdi", "long arg0");
	mu_assert_streq(rz_analysis_cc_arg(analysis, long_name, 2), "stack", "long argn");

	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_analysis_cc_cache_coherence() {
	RzAnalysis *analysis = ref_analysis();
	Sdb *sdb_cc = rz_analysis_get_sdb_cc(analysis);

	// Populate cache and verify repeated hits
	mu_assert_true(rz_analysis_cc_exist(analysis, "sectarian"), "cc exists");
	mu_assert_eq(rz_analysis_cc_max_arg(analysis, "sectarian"), 2, "maxargs");
	mu_assert_streq(rz_analysis_cc_ret(analysis, "sectarian"), "rax", "ret");
	mu_assert_streq(rz_analysis_cc_arg(analysis, "sectarian", 0), "rdx", "arg0");
	mu_assert_streq(rz_analysis_cc_arg(analysis, "sectarian", 1), "rcx", "arg1");
	mu_assert_streq(rz_analysis_cc_arg(analysis, "sectarian", 2), "stack", "argn fallback");
	mu_assert_streq(rz_analysis_cc_arg(analysis, "sectarian", ST32_MAX), "stack", "ST32_MAX argn");

	// Direct Sdb mutations must invalidate cache via generation bump
	sdb_set(sdb_cc, "cc.sectarian.ret", "rbx");
	mu_assert_streq(rz_analysis_cc_ret(analysis, "sectarian"), "rbx", "direct sdb_set updates ret");

	rz_analysis_cc_set_self(analysis, "sectarian", "rsi");
	rz_analysis_cc_set_error(analysis, "sectarian", "rdi");
	mu_assert_streq(rz_analysis_cc_self(analysis, "sectarian"), "rsi", "cached self updated");
	mu_assert_streq(rz_analysis_cc_error(analysis, "sectarian"), "rdi", "cached error updated");

	// Default cc and syscc cache coherence
	mu_assert_null(rz_analysis_cc_default(analysis), "default cc initially null");
	rz_analysis_set_cc_default(analysis, "sectarian");
	mu_assert_streq(rz_analysis_cc_default(analysis), "sectarian", "default cc updated");
	rz_analysis_set_syscc_default(analysis, "sectarian");
	mu_assert_streq(rz_analysis_syscc_default(analysis), "sectarian", "default syscc updated");

	// Overflow cache capacity (> RZ_ANALYSIS_CC_CACHE_SIZE = 8) to exercise eviction
	for (int i = 0; i < 12; i++) {
		char expr[64];
		char name[32];
		rz_strf(name, "cc_%d", i);
		rz_strf(expr, "rax %s(rdi, rsi)", name);
		mu_assert_true(rz_analysis_cc_set(analysis, expr), "set extra cc");
		mu_assert_true(rz_analysis_cc_exist(analysis, name), "extra cc exists");
		mu_assert_streq(rz_analysis_cc_arg(analysis, name, 1), "rsi", "extra cc arg1");
	}
	// Evicted original entry reloads accurately
	mu_assert_streq(rz_analysis_cc_ret(analysis, "sectarian"), "rbx", "evicted entry reloads");

	// sdb_drain into sdb_cc must preserve monotonic invalidation
	Sdb *replacement = sdb_new0();
	sdb_set(replacement, "fresh", "cc");
	sdb_set(replacement, "cc.fresh.ret", "r0");
	sdb_set(replacement, "cc.fresh.arg0", "r1");
	sdb_set(replacement, "cc.fresh.maxargs", "1");
	sdb_drain(sdb_cc, replacement);
	mu_assert_false(rz_analysis_cc_exist(analysis, "sectarian"), "old cc gone after drain");
	mu_assert_true(rz_analysis_cc_exist(analysis, "fresh"), "new cc visible after drain");
	mu_assert_streq(rz_analysis_cc_ret(analysis, "fresh"), "r0", "drained ret");
	mu_assert_streq(rz_analysis_cc_arg(analysis, "fresh", 0), "r1", "drained arg0");

	// sdb_reset invalidates cache
	sdb_reset(sdb_cc);
	mu_assert_false(rz_analysis_cc_exist(analysis, "fresh"), "cc gone after sdb_reset");

	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_analysis_cc_func_fallback() {
	RzAnalysis *analysis = ref_analysis();
	rz_analysis_set_cc_default(analysis, "sectarian");
	mu_assert_true(rz_analysis_cc_set(analysis, "eax fastcall(ecx, edx, stack)"), "set fastcall");

	const char *sdb_in =
		"known_fn=func\n"
		"func.known_fn.args=2\n"
		"func.known_fn.arg.0=void *,a\n"
		"func.known_fn.arg.1=void *,b\n"
		"func.known_fn.ret=void\n"
		"func.known_fn.cc=fastcall\n"
		"legacy_fn=func\n"
		"func.legacy_fn.args=0\n"
		"func.legacy_fn.ret=void\n"
		"func.legacy_fn.cc=stdapi\n";
	mu_assert_true(rz_type_db_load_callables_sdb_str(analysis->typedb, sdb_in), "load callables");

	mu_assert_streq(rz_analysis_cc_func(analysis, "known_fn"), "fastcall", "valid cc returned");
	mu_assert_streq(rz_analysis_cc_func(analysis, "legacy_fn"), "sectarian", "unknown cc falls back to default");

	RzAnalysisFunction *fcn = rz_analysis_create_function(analysis, "f_test", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "create function");
	fcn->cc = rz_str_constpool_get(&analysis->constpool, "sectarian");

	RzCallable *legacy = rz_type_func_get(analysis->typedb, "legacy_fn");
	mu_assert_notnull(legacy, "legacy callable");
	rz_analysis_function_set_type(analysis, fcn, legacy);
	mu_assert_streq(fcn->cc, "sectarian", "unknown callable cc does not overwrite valid function cc");

	RzCallable *known = rz_type_func_get(analysis->typedb, "known_fn");
	mu_assert_notnull(known, "known callable");
	rz_analysis_function_set_type(analysis, fcn, known);
	mu_assert_streq(fcn->cc, "fastcall", "valid callable cc applied to function");

	rz_analysis_free(analysis);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_rz_analysis_cc_set);
	mu_run_test(test_rz_analysis_cc_set_self_err);
	mu_run_test(test_rz_analysis_cc_get);
	mu_run_test(test_rz_analysis_cc_get_self_err);
	mu_run_test(test_rz_analysis_cc_del);
	mu_run_test(test_rz_analysis_cc_args_and_long_name);
	mu_run_test(test_rz_analysis_cc_cache_coherence);
	mu_run_test(test_rz_analysis_cc_func_fallback);
	return tests_passed != tests_run;
}

mu_main(all_tests)
