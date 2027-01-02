// SPDX-FileCopyrightText: 2021 ret2libc <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_project.h>
#include "minunit.h"

static const RzCmdDescArg string_args[] = {
	{ .name = "s", .type = RZ_CMD_ARG_TYPE_STRING },
	{ 0 },
};
static const RzCmdDescHelp string_help = {
	.summary = "string help",
	.args = string_args,
};
static const RzCmdDescArg cmd_args[] = {
	{ .name = "c", .type = RZ_CMD_ARG_TYPE_CMD },
	{ 0 },
};
static const RzCmdDescHelp cmd_help = {
	.summary = "cmd help",
	.args = cmd_args,
};
static const RzCmdDescArg cmd_last_args[] = {
	{ .name = "c", .type = RZ_CMD_ARG_TYPE_CMD, .flags = RZ_CMD_ARG_FLAG_LAST },
	{ 0 },
};
static const RzCmdDescHelp cmd_last_help = {
	.summary = "cmd_last help",
	.args = cmd_last_args,
};
static const RzCmdDescArg cmd_last_opt_args[] = {
	{ .name = "c1", .type = RZ_CMD_ARG_TYPE_CMD },
	{ .name = "c2", .type = RZ_CMD_ARG_TYPE_CMD, .flags = RZ_CMD_ARG_FLAG_LAST, .optional = true },
	{ 0 },
};
static const RzCmdDescHelp cmd_last_opt_help = {
	.summary = "cmd_last help",
	.args = cmd_last_opt_args,
};

static const RzCmdDescArg no_args[] = {
	{ 0 },
};
static const RzCmdDescHelp fail_help = {
	.summary = "fail help",
	.args = no_args,
};
static const RzCmdDescHelp peek_help = {
	.summary = "peek help",
	.args = no_args,
};
static const RzCmdDescHelp quit_help = {
	.summary = "quit help",
	.args = no_args,
};

static RzCmdStatus peeked_status;

static RzCmdStatus string_handler(RzCore *core, int argc, const char **argv) {
	return argc == 2 ? RZ_CMD_STATUS_OK : RZ_CMD_STATUS_ERROR;
}

static RzCmdStatus cmd_handler(RzCore *core, int argc, const char **argv) {
	return argc == 2 ? RZ_CMD_STATUS_OK : RZ_CMD_STATUS_ERROR;
}

static RzCmdStatus cmd_last_handler(RzCore *core, int argc, const char **argv) {
	return argc == 2 ? RZ_CMD_STATUS_OK : RZ_CMD_STATUS_ERROR;
}

static RzCmdStatus cmd_last_with_at_handler(RzCore *core, int argc, const char **argv) {
	mu_assert_eq(argc, 2, "just one arg");
	mu_assert_streq(argv[1], "string hello \\@ 0xdeadbeef", "the command should be passed as argument");
	return RZ_CMD_STATUS_OK;
}

static RzCmdStatus cmd_last_opt_handler(RzCore *core, int argc, const char **argv) {
	if (argc >= 2) {
		mu_assert_streq(argv[1], "string 'hello everybody'", "first cmd, non optional, should be string");
	}
	if (argc == 3) {
		mu_assert_streq(argv[2], "cmd string\\ hello", "second cmd, optional, should be cmd");
		RzCmdStatus s = rz_core_cmd0_rzshell(core, argv[2]);
		mu_assert_eq(s, RZ_CMD_STATUS_OK, "cmd_last second arg should be executed well");
	}
	return RZ_CMD_STATUS_OK;
}

static RzCmdStatus fail_handler(RzCore *core, int argc, const char **argv) {
	return RZ_CMD_STATUS_ERROR;
}

static RzCmdStatus peek_handler(RzCore *core, int argc, const char **argv) {
	peeked_status = core->last_cmd_status;
	return RZ_CMD_STATUS_OK;
}

static RzCmdStatus quit_handler(RzCore *core, int argc, const char **argv) {
	return RZ_CMD_STATUS_EXIT;
}

static RzCmd *old_rcmd = NULL;

static RzCore *fake_core_new(void) {
	RzCore *core = rz_core_new();
	old_rcmd = core->rcmd;
	core->rcmd = rz_core_cmd_new(core, true);
	RzCmdDesc *root = rz_cmd_get_root(core->rcmd);
	rz_cmd_desc_argv_new(core->rcmd, root, "string", string_handler, &string_help);
	rz_cmd_desc_argv_new(core->rcmd, root, "cmd", cmd_handler, &cmd_help);
	rz_cmd_desc_argv_new(core->rcmd, root, "cmd_last", cmd_last_handler, &cmd_last_help);
	rz_cmd_desc_argv_new(core->rcmd, root, "cmd_last_with_at", cmd_last_with_at_handler, &cmd_last_help);
	rz_cmd_desc_argv_new(core->rcmd, root, "cmd_last_opt", cmd_last_opt_handler, &cmd_last_opt_help);
	rz_cmd_desc_argv_new(core->rcmd, root, "fail", fail_handler, &fail_help);
	rz_cmd_desc_argv_new(core->rcmd, root, "peek", peek_handler, &peek_help);
	rz_cmd_desc_argv_new(core->rcmd, root, "quit", quit_handler, &quit_help);
	return core;
}

static void fake_core_free(RzCore *core) {
	rz_cmd_free(core->rcmd);
	core->rcmd = old_rcmd;
	rz_core_free(core);
}

static bool test_arg_cmd(void) {
	RzCore *core = fake_core_new();
	RzCmdStatus s = rz_core_cmd0_rzshell(core, "cmd \"string hello\"");
	mu_assert_eq(s, RZ_CMD_STATUS_OK, "argument cmd is passed");
	fake_core_free(core);
	mu_end;
}

static bool test_arg_cmd_last(void) {
	RzCore *core = fake_core_new();
	RzCmdStatus s = rz_core_cmd0_rzshell(core, "cmd_last string hello");
	mu_assert_eq(s, RZ_CMD_STATUS_OK, "argument cmd is passed as a single arg");
	fake_core_free(core);
	mu_end;
}

static bool test_arg_cmd_last_with_at(void) {
	RzCore *core = fake_core_new();
	RzCmdStatus s = rz_core_cmd0_rzshell(core, "cmd_last_with_at string hello \\@ 0xdeadbeef");
	mu_assert_eq(s, RZ_CMD_STATUS_OK, "argument cmd is passed as a single arg");
	fake_core_free(core);
	mu_end;
}

static bool test_arg_cmd_last_opt(void) {
	RzCore *core = fake_core_new();
	RzCmdStatus s = rz_core_cmd0_rzshell(core, "cmd_last_opt \"string 'hello everybody'\" cmd 'string hello'");
	mu_assert_eq(s, RZ_CMD_STATUS_OK, "argument cmd is passed as a single arg");
	s = rz_core_cmd0_rzshell(core, "cmd_last_opt \"string 'hello everybody'\"");
	mu_assert_eq(s, RZ_CMD_STATUS_OK, "argument cmd is passed as a single arg");
	fake_core_free(core);
	mu_end;
}

static bool test_last_cmd_status(void) {
	RzCore *core = fake_core_new();
	mu_assert_eq(core->last_cmd_status, RZ_CMD_STATUS_INVALID, "no command ran yet");
	rz_core_cmd0_rzshell(core, "string hello");
	mu_assert_eq(core->last_cmd_status, RZ_CMD_STATUS_OK, "success should be tracked");
	rz_core_cmd0_rzshell(core, "zzz");
	mu_assert_eq(core->last_cmd_status, RZ_CMD_STATUS_NONEXISTINGCMD, "unknown command should be tracked");
	rz_core_cmd0_rzshell(core, "string");
	mu_assert_eq(core->last_cmd_status, RZ_CMD_STATUS_WRONG_ARGS, "wrong arguments should be tracked");
	rz_core_cmd0_rzshell(core, "fail; peek");
	mu_assert_eq(peeked_status, RZ_CMD_STATUS_ERROR, "a statement should see the status of the previous one");
	mu_assert_eq(core->last_cmd_status, RZ_CMD_STATUS_ERROR, "the line should keep the status of its failing statement");
	rz_core_cmd0_rzshell(core, "quit");
	mu_assert_eq(core->last_cmd_status, RZ_CMD_STATUS_EXIT, "quitting should be tracked");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "fail; quit"), RZ_CMD_STATUS_EXIT, "the line should still quit");
	mu_assert_eq(core->last_cmd_status, RZ_CMD_STATUS_ERROR, "quitting should not hide an earlier failure");
	rz_core_cmd0_rzshell(core, "string \"hello");
	mu_assert_eq(core->last_cmd_status, RZ_CMD_STATUS_INVALID, "parse errors should be tracked");
	fake_core_free(core);
	mu_end;
}

static bool test_cmd_str_status(void) {
	RzCore *core = rz_core_new();
	RzCmdStatus status = RZ_CMD_STATUS_INVALID;
	char *out = rz_core_cmd_str_status(core, "echo hello", &status);
	mu_assert_streq_free(out, "hello\n", "output of a successful command");
	mu_assert_eq(status, RZ_CMD_STATUS_OK, "status of a successful command");
	out = rz_core_cmd_str_status(core, "zzz", &status);
	mu_assert_streq_free(out, "", "a missing command prints nothing");
	mu_assert_eq(status, RZ_CMD_STATUS_NONEXISTINGCMD, "status of a missing command");
	out = rz_core_cmd_str_status(core, "echo partial; zzz", &status);
	mu_assert_streq_free(out, "partial\n", "the output should be kept on failure");
	mu_assert_eq(status, RZ_CMD_STATUS_NONEXISTINGCMD, "status of a failed command line");
	mu_assert_null(rz_core_cmd_str(core, "echo partial; zzz"), "rz_core_cmd_str() should still discard a failed output");
	rz_core_free(core);
	mu_end;
}

static RzCmdStatus diag_levels_handler(RzCore *core, int argc, const char **argv) {
	RZ_LOG_INFO("diag-ignored-info\n");
	rz_log("test", "test", 1, RZ_LOGLVL_NONE, NULL, "diag-ignored-none\n");
	RZ_LOG_WARN("\r\n");
	RZ_LOG_WARN("diag-warn-msg\n");
	RZ_LOG_FATAL("diag-fatal-msg\n");
	for (int i = 0; i < 35; i++) {
		RZ_LOG_WARN("diag-cap-%d\n", i);
	}
	return RZ_CMD_STATUS_OK;
}

static RzCmdStatus diag_empty_warn_handler(RzCore *core, int argc, const char **argv) {
	RZ_LOG_WARN("\r\n");
	return RZ_CMD_STATUS_OK;
}

static RzCmdStatus diag_invalid_handler(RzCore *core, int argc, const char **argv) {
	return RZ_CMD_STATUS_INVALID;
}

static RzCmdStatus diag_disable_and_log_handler(RzCore *core, int argc, const char **argv) {
	rz_config_set_bool(core->config, "cfg.cmd.diagnostics", false);
	RZ_LOG_ERROR("diag-ignored-after-disable\n");
	return RZ_CMD_STATUS_OK;
}

static RzCmdStatus nested_merge_handler(RzCore *core, int argc, const char **argv) {
	rz_core_cmd0_rzshell(core, "s foo");
	RZ_LOG_ERROR("outer-merge-diag\n");
	return RZ_CMD_STATUS_ERROR;
}

static RzCmdStatus nested_empty_inner_handler(RzCore *core, int argc, const char **argv) {
	rz_core_cmd0_rzshell(core, "s 0");
	RZ_LOG_ERROR("outer-only-diag\n");
	return RZ_CMD_STATUS_ERROR;
}

static RzCmdStatus nested_exit_handler(RzCore *core, int argc, const char **argv) {
	rz_core_cmd0_rzshell(core, "s 0");
	return RZ_CMD_STATUS_EXIT;
}

static RzCmdStatus warn_ok_handler(RzCore *core, int argc, const char **argv) {
	RZ_LOG_WARN("inner-ok-warn\n");
	return RZ_CMD_STATUS_OK;
}

static RzCmdStatus nested_warn_fail_handler(RzCore *core, int argc, const char **argv) {
	rz_core_cmd0_rzshell(core, "zdiag_warn_ok");
	RZ_LOG_ERROR("outer-after-warn-err\n");
	return RZ_CMD_STATUS_ERROR;
}

static RzCmdStatus nested_prewarn_ok_handler(RzCore *core, int argc, const char **argv) {
	RZ_LOG_WARN("pre-inner-warn\n");
	rz_core_cmd0_rzshell(core, "s 0");
	RZ_LOG_WARN("post-inner-warn\n");
	return RZ_CMD_STATUS_OK;
}

static RzCmdStatus diag_last_fail_handler(RzCore *core, int argc, const char **argv) {
	RZ_LOG_ERROR("last-arg-failed\n");
	return RZ_CMD_STATUS_ERROR;
}

static RzCmdStatus exit_json_handler(RzCore *core, int argc, const char **argv, RzOutputMode mode) {
	return RZ_CMD_STATUS_EXIT;
}

static RzCmdStatus nonl_json_handler(RzCore *core, int argc, const char **argv, RzOutputMode mode) {
	rz_cons_print(core->cons, "{}");
	return RZ_CMD_STATUS_OK;
}

static RzCmdStatus invalid_json_handler(RzCore *core, int argc, const char **argv, RzOutputMode mode) {
	return RZ_CMD_STATUS_INVALID;
}

static RzCmdStatus nested_merge_json_handler(RzCore *core, int argc, const char **argv, RzOutputMode mode) {
	return nested_merge_handler(core, argc, argv);
}

static RzCmdStatus disable_diag_json_handler(RzCore *core, int argc, const char **argv, RzOutputMode mode) {
	return diag_disable_and_log_handler(core, argc, argv);
}

static RzCmdStatus enable_diag_json_handler(RzCore *core, int argc, const char **argv, RzOutputMode mode) {
	rz_config_set_bool(core->config, "cfg.cmd.diagnostics", true);
	return RZ_CMD_STATUS_OK;
}

static int test_prompt_eof_fgets(char *buf, int len, void *user) {
	return -2;
}

static const RzCmdDescHelp diag_test_help = {
	.summary = "diag test helper",
	.args = (const RzCmdDescArg[]){ { 0 } },
};

static const RzCmdDescHelp diag_last_help = {
	.summary = "diag last-arg helper",
	.args = (const RzCmdDescArg[]){
		{ .name = "s", .type = RZ_CMD_ARG_TYPE_STRING, .flags = RZ_CMD_ARG_FLAG_LAST },
		{ 0 },
	},
};

static const RzCmdDescHelp diag_opt_str_help = {
	.summary = "diag optional arg helper",
	.args = (const RzCmdDescArg[]){
		{ .name = "x", .type = RZ_CMD_ARG_TYPE_STRING, .optional = true },
		{ 0 },
	},
};

static const RzCmdDescHelp diag_args_str_help = {
	.summary = "diag explicit args_str helper",
	.args_str = "<custom>",
	.args = (const RzCmdDescArg[]){
		{ .name = "x", .type = RZ_CMD_ARG_TYPE_STRING },
		{ 0 },
	},
};

static const RzCmdDescHelp diag_nosummary_help = {
	.summary = NULL,
	.args = (const RzCmdDescArg[]){
		{ .name = "x", .type = RZ_CMD_ARG_TYPE_STRING },
		{ 0 },
	},
};

static bool test_last_cmd_status_verbose_json(void) {
	RzCore *core = rz_core_new();
	RzCmdStatus status = RZ_CMD_STATUS_INVALID;
	RzCmdDesc *root = rz_cmd_get_root(core->rcmd);
	rz_cmd_desc_argv_new(core->rcmd, root, "zdiag_levels", diag_levels_handler,
		&diag_test_help);
	rz_cmd_desc_argv_new(core->rcmd, root, "zdiag_empty_warn", diag_empty_warn_handler,
		&diag_test_help);
	rz_cmd_desc_argv_new(core->rcmd, root, "zdiag_invalid", diag_invalid_handler,
		&diag_test_help);
	rz_cmd_desc_argv_new(core->rcmd, root, "zdiag_dislog", diag_disable_and_log_handler,
		&diag_test_help);
	rz_cmd_desc_argv_new(core->rcmd, root, "zdiag_merge", nested_merge_handler,
		&diag_test_help);
	rz_cmd_desc_argv_new(core->rcmd, root, "zdiag_outer", nested_empty_inner_handler,
		&diag_test_help);
	rz_cmd_desc_argv_new(core->rcmd, root, "zdiag_nexit", nested_exit_handler,
		&diag_test_help);
	rz_cmd_desc_argv_new(core->rcmd, root, "zdiag_warn_ok", warn_ok_handler,
		&diag_test_help);
	rz_cmd_desc_argv_new(core->rcmd, root, "zdiag_warn_fail", nested_warn_fail_handler,
		&diag_opt_str_help);
	rz_cmd_desc_argv_new(core->rcmd, root, "zdiag_prewarn_ok", nested_prewarn_ok_handler,
		&diag_test_help);
	rz_cmd_desc_argv_new(core->rcmd, root, "zdiag_last", diag_last_fail_handler,
		&diag_last_help);
	rz_cmd_desc_argv_modes_new(core->rcmd, root, "zdiag_exit", RZ_OUTPUT_MODE_JSON,
		exit_json_handler, &diag_opt_str_help);
	rz_cmd_desc_group_new(core->rcmd, root, "zdiag_selfgrp", diag_levels_handler,
		&diag_args_str_help, &diag_test_help);
	rz_cmd_desc_argv_new(core->rcmd, root, "zdiag_args", diag_levels_handler,
		&diag_args_str_help);
	rz_cmd_desc_argv_new(core->rcmd, root, "zdiag_nosum", diag_levels_handler,
		&diag_nosummary_help);
	RzCmdDesc *vanish_cd = rz_cmd_desc_argv_new(core->rcmd, root, "zdiag_vanish",
		diag_levels_handler, &diag_args_str_help);
	rz_cmd_desc_argv_modes_new(core->rcmd, root, "zdiag_nonl", RZ_OUTPUT_MODE_JSON,
		nonl_json_handler, &diag_test_help);
	rz_cmd_desc_argv_modes_new(core->rcmd, root, "zdiag_inv", RZ_OUTPUT_MODE_JSON,
		invalid_json_handler, &diag_test_help);
	rz_cmd_desc_argv_modes_new(core->rcmd, root, "zdiag_mrg", RZ_OUTPUT_MODE_JSON,
		nested_merge_json_handler, &diag_test_help);
	rz_cmd_desc_argv_modes_new(core->rcmd, root, "zdiag_dis", RZ_OUTPUT_MODE_JSON,
		disable_diag_json_handler, &diag_test_help);
	rz_cmd_desc_argv_modes_new(core->rcmd, root, "zdiag_enb", RZ_OUTPUT_MODE_JSON,
		enable_diag_json_handler, &diag_test_help);

	// Disabled by default: does not allocate last_cmd_info
	mu_assert_false(core->cmd_diagnostics, "cfg.cmd.diagnostics should default to false");
	rz_core_cmd0_rzshell(core, "agfj");
	mu_assert_null(core->last_cmd_info, "disabled diagnostics must not allocate last_cmd_info");

	// Enable cfg.cmd.diagnostics
	rz_config_set_bool(core->config, "cfg.cmd.diagnostics", true);
	mu_assert_true(core->cmd_diagnostics, "cfg.cmd.diagnostics should be enabled");

	// NONEXISTINGCMD ending with '?' + args skips suggestion lookup
	rz_core_cmd0_rzshell(core, "s? foo");
	char *out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_eq(status, RZ_CMD_STATUS_OK, "_sj should succeed");
	mu_assert_notnull(strstr(out, "\"code\":\"NONEXISTINGCMD\""), "expected NONEXISTINGCMD");
	mu_assert_null(strstr(out, "\"suggestion\":"), "expected no suggestion for 's? foo'");
	free(out);

	// Large subcommand group caps suggestion.subcommands at 24
	rz_core_cmd0_rzshell(core, "azzz");
	out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_notnull(strstr(out, "\"suggestion\":{\"command\":\"a\""),
		"expected 'a' group suggestion");
	mu_assert_notnull(strstr(out, "\"subcommands\":["), "expected capped subcommands");
	free(out);

	// Custom descriptor explicit args_str in suggestion
	rz_core_cmd0_rzshell(core, "zdiag_args");
	out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_notnull(strstr(out, "\"args_str\":\"<custom>\""),
		"expected explicit args_str in suggestion");
	free(out);

	// Warning, fatal, newline-only skip, and RZ_CORE_CMD_MAX_DIAGNOSTICS (32) cap
	RzLogLevel prev_log_level = rz_log_get_level();
	rz_log_set_level(RZ_LOGLVL_INFO);
	rz_log_set_abortlevel(RZ_LOGLVL_NONE);
	rz_core_cmd0_rzshell(core, "zdiag_levels");
	rz_log_set_abortlevel(RZ_LOGLVL_FATAL);
	rz_log_set_level(prev_log_level);
	out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_notnull(strstr(out, "\"error\":null"), "expected error:null on OK command");
	mu_assert_notnull(strstr(out, "\"level\":\"warning\",\"message\":\"diag-warn-msg\""),
		"expected warning level diagnostic");
	mu_assert_notnull(strstr(out, "\"level\":\"fatal\",\"message\":\"diag-fatal-msg\""),
		"expected fatal level diagnostic");
	mu_assert_null(strstr(out, "diag-ignored-info"), "info logs must be ignored");
	mu_assert_null(strstr(out, "diag-ignored-none"), "NONE logs must be ignored");
	mu_assert_null(strstr(out, "diag-cap-34"), "diagnostics must be capped at 32");
	free(out);

	// OK command logging only CR/LF yields allocated info with empty diagnostics
	rz_core_cmd0_rzshell(core, "zdiag_empty_warn");
	out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_streq_free(out, "{\"error\":null}\n",
		"newline-only warning on OK command must not emit diagnostics array");

	// WRONG_ARGS on ARGV_MODES, NULL summary, and removed command descriptors
	rz_core_cmd0_rzshell(core, "zdiag_nonlj extra");
	out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_notnull(strstr(out, "\"modes\":[\"j\"]"),
		"expected ARGV_MODES suggestion modes");
	free(out);

	rz_core_cmd0_rzshell(core, "zdiag_nosum");
	out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_notnull(strstr(out, "\"suggestion\":{\"command\":\"zdiag_nosum\""),
		"expected suggestion for descriptor without summary");
	mu_assert_null(strstr(out, "\"summary\":"),
		"NULL summary must be omitted from suggestion");
	free(out);

	rz_core_cmd0_rzshell(core, "zdiag_vanish");
	mu_assert_true(rz_cmd_desc_remove(core->rcmd, vanish_cd),
		"removing temporary command descriptor should succeed");
	out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_notnull(strstr(out, "\"code\":\"WRONG_ARGS\""),
		"removed descriptor must still report WRONG_ARGS");
	mu_assert_null(strstr(out, "\"suggestion\":"),
		"removed descriptor must omit suggestion cleanly");
	free(out);

	// INVALID handler -> command and execution error diagnostic captured
	rz_core_cmd0_rzshell(core, "zdiag_invalid");
	out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_notnull(strstr(out, "\"code\":\"INVALID\""), "expected INVALID code");
	mu_assert_notnull(strstr(out, "\"command\":\"zdiag_invalid\""),
		"expected failing invalid command name");
	mu_assert_notnull(strstr(out, "Error while executing command: zdiag_invalid"),
		"INVALID command must capture execution error diagnostic");
	free(out);

	// Standalone q sets EXIT status with NULL last_cmd_info
	rz_core_cmd0_rzshell(core, "q");
	mu_assert_null(core->last_cmd_info, "standalone q must not allocate last_cmd_info");
	out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_streq_free(out,
		"{\"error\":{\"code\":\"EXIT\","
		"\"message\":\"Command requested to exit the prompt\"}}\n",
		"standalone q must emit minimal EXIT JSON");

	// Nested failing command merges outer diagnostics into inner last_cmd_info
	rz_core_cmd0_rzshell(core, "zdiag_merge");
	out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_notnull(strstr(out, "Cannot seek to unknown address"),
		"expected inner diagnostic preserved");
	mu_assert_notnull(strstr(out, "outer-merge-diag"),
		"expected outer diagnostic merged into inner info");
	free(out);

	// Nested OK inner + failing outer preserves outer diagnostics
	rz_core_cmd0_rzshell(core, "zdiag_outer");
	out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_notnull(strstr(out, "outer-only-diag"),
		"expected outer diagnostic when inner had no info");
	free(out);

	// Nested OK inner + EXIT outer with NULL cap->info
	rz_core_cmd0_rzshell(core, "zdiag_nexit");
	out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_streq_free(out,
		"{\"error\":{\"code\":\"EXIT\","
		"\"message\":\"Command requested to exit the prompt\"}}\n",
		"nested exit without outer info must report EXIT");

	// Empty command clears stale last_cmd_info when cmd.repeat is false
	rz_config_set_bool(core->config, "cmd.repeat", false);
	rz_core_cmd0_rzshell(core, "s foo");
	rz_core_cmd0_rzshell(core, "");
	out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_streq_free(out, "{\"error\":null}\n",
		"empty command must clear stale diagnostics from previous failure");

	// cfg.json.status + cfg.cmd.diagnostics inserts newline after non-NL JSON output
	rz_config_set_bool(core->config, "cfg.json.status", true);
	rz_cons_reset(core->cons);
	rz_core_cmd0_rzshell(core, "zdiag_nonlj");
	const char *nonl_out = rz_cons_get_buffer(core->cons);
	mu_assert_streq(nonl_out, "{}\n{\"error\":null}\n",
		"cfg.json.status with diagnostics must add newline before status line");
	rz_config_set_bool(core->config, "cfg.json.status", false);

	// Diagnostics logged during an OK command are still reported by _sj
	rz_core_cmd0_rzshell(core, "flt:nonexistent_column_xyz");
	out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_notnull(strstr(out, "\"error\":null"), "expected error:null for OK status");
	mu_assert_notnull(strstr(out, "\"diagnostics\":["),
		"expected diagnostics array on OK command with log");
	mu_assert_notnull(strstr(out, "Invalid column"), "expected table column diagnostic");
	free(out);

	// Quitting after a failure must preserve error diagnostics
	rz_core_cmd0_rzshell(core, "wx; q");
	mu_assert_eq(core->last_cmd_status, RZ_CMD_STATUS_WRONG_ARGS,
		"q must not hide earlier failure");
	out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_notnull(strstr(out, "\"code\":\"WRONG_ARGS\""),
		"q must not hide earlier diagnostics");
	free(out);

	rz_core_cmd0_rzshell(core, "s foo; q");
	mu_assert_eq(core->last_cmd_status, RZ_CMD_STATUS_ERROR,
		"q after ERROR statement must not hide earlier failure");
	out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_notnull(strstr(out, "\"code\":\"ERROR\""),
		"q after ERROR statement must preserve ERROR status");
	mu_assert_notnull(strstr(out, "Cannot seek to unknown address"),
		"q after ERROR statement must preserve earlier diagnostics");
	free(out);

	// Prompt hooks (cmd.prompt) must not clobber last_cmd_info
	rz_core_cmd0_rzshell(core, "s foo");
	rz_config_set_string(core->config, "cmd.prompt", "s bar");
	int (*prev_fgets)(char *, int, void *) = core->cons->user_fgets;
	core->cons->user_fgets = test_prompt_eof_fgets;
	mu_assert_eq(rz_core_prompt(core, false), RZ_CORE_CMD_EXIT,
		"prompt stub should return EOF exit");
	core->cons->user_fgets = prev_fgets;
	rz_config_set_string(core->config, "cmd.prompt", "");
	out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_notnull(strstr(out, "Cannot seek to unknown address 'foo'"),
		"set_prompt must preserve user last_cmd_info across cmd.prompt");
	mu_assert_null(strstr(out, "'bar'"),
		"cmd.prompt failure must not replace user last_cmd_info");
	free(out);

	// Disabling inside a handler ignores subsequent logs and detaches on exit
	rz_core_cmd0_rzshell(core, "zdiag_dislog");
	mu_assert_false(core->cmd_diagnostics, "handler should disable cfg.cmd.diagnostics");
	mu_assert_null(core->last_cmd_info, "disabling inside handler must not store diagnostics");
	rz_config_set_bool(core->config, "cfg.cmd.diagnostics", true);

	// Disabling mid-line detaches capture before subsequent statements
	out = rz_core_cmd_str_status(core, "e cfg.cmd.diagnostics=false; s foo; _sj", &status);
	mu_assert_streq_free(out,
		"{\"error\":{\"code\":\"ERROR\",\"message\":\"Command execution failed\"}}\n",
		"mid-line disable must detach capture and revert _sj");
	mu_assert_null(core->last_cmd_info, "disabling must free cached last_cmd_info");

	// Enabling mid-line works for subsequent statements on the same line
	out = rz_core_cmd_str_status(core, "e cfg.cmd.diagnostics=true; s foo; _sj", &status);
	mu_assert_notnull(strstr(out, "\"code\":\"ERROR\""),
		"mid-line enable should capture ERROR status on subsequent statements");
	mu_assert_notnull(strstr(out, "\"args\":[\"foo\"]"),
		"mid-line enable should capture args on subsequent statements");
	mu_assert_notnull(strstr(out, "Cannot seek to unknown address"),
		"mid-line enable should capture diagnostics on subsequent statements");
	free(out);

	// Mid-line enable also captures NONEXISTINGCMD suggestions before line abort
	rz_config_set_bool(core->config, "cfg.cmd.diagnostics", false);
	rz_core_cmd0_rzshell(core, "e cfg.cmd.diagnostics=true; agfj");
	out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_notnull(strstr(out, "\"suggestion\":{\"command\":\"agf\""),
		"mid-line enable should capture NONEXISTINGCMD suggestion");
	free(out);

	// Nested inner OK+warning followed by outer failure preserves outer command/args and both diagnostics
	rz_core_cmd0_rzshell(core, "zdiag_warn_fail myarg");
	out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_notnull(strstr(out, "\"command\":\"zdiag_warn_fail\""),
		"outer command must be preserved after inner warning");
	mu_assert_notnull(strstr(out, "\"args\":[\"myarg\"]"),
		"outer args must be preserved after inner warning");
	mu_assert_notnull(strstr(out, "inner-ok-warn"),
		"inner warning diagnostic must be preserved");
	mu_assert_notnull(strstr(out, "outer-after-warn-err"),
		"outer error diagnostic must be preserved");
	free(out);

	// Outer OK warning logged before a clean inner OK command must not be lost
	rz_core_cmd0_rzshell(core, "zdiag_prewarn_ok");
	out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_notnull(strstr(out, "\"error\":null"), "expected error:null on OK command");
	mu_assert_notnull(strstr(out, "pre-inner-warn"),
		"pre-inner warning must survive nested clean OK command");
	mu_assert_notnull(strstr(out, "post-inner-warn"),
		"post-inner warning must be preserved");
	free(out);

	// Pre-mutation typed args are preserved for RZ_CMD_ARG_FLAG_LAST commands
	rz_core_cmd0_rzshell(core, "zdiag_last a b c");
	out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_notnull(strstr(out, "\"args\":[\"a\",\"b\",\"c\"]"),
		"args must reflect typed tokens before args_preprocessing joins them");
	free(out);

	// cfg.json.status + cfg.cmd.diagnostics preserves command/args on EXIT JSON commands
	rz_config_set_bool(core->config, "cfg.json.status", true);
	rz_cons_reset(core->cons);
	rz_core_cmd0_rzshell(core, "zdiag_exitj x");
	const char *exitj_out = rz_cons_get_buffer(core->cons);
	mu_assert_notnull(strstr(exitj_out, "\"code\":\"EXIT\""),
		"cfg.json.status must emit EXIT code");
	mu_assert_notnull(strstr(exitj_out, "\"command\":\"zdiag_exitj\""),
		"cfg.json.status must emit command on EXIT even without captured info");
	mu_assert_notnull(strstr(exitj_out, "\"args\":[\"x\"]"),
		"cfg.json.status must emit typed args on EXIT");
	rz_config_set_bool(core->config, "cfg.json.status", false);

	// Self-only GROUP descriptor must omit empty subcommands array
	rz_core_cmd0_rzshell(core, "zdiag_selfgrp");
	out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_notnull(strstr(out, "\"suggestion\":{\"command\":\"zdiag_selfgrp\""),
		"expected self-only group suggestion");
	mu_assert_null(strstr(out, "\"subcommands\":"),
		"self-only group must not emit empty subcommands array");
	free(out);

	// Quiet log.level=NONE still captures WARN/ERROR diagnostics in _sj
	prev_log_level = rz_log_get_level();
	rz_log_set_level(RZ_LOGLVL_NONE);
	rz_core_cmd0_rzshell(core, "s foo");
	rz_log_set_level(prev_log_level);
	out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_notnull(strstr(out, "Cannot seek to unknown address 'foo'"),
		"cfg.cmd.diagnostics must capture error diagnostics even when log.level=NONE");
	free(out);

	// Project config load must not overwrite cfg.cmd.diagnostics
	Sdb *proj_db = sdb_new0();
	rz_config_set_bool(core->config, "cfg.cmd.diagnostics", false);
	rz_serialize_core_save(proj_db, core, NULL);
	rz_config_set_bool(core->config, "cfg.cmd.diagnostics", true);
	RzSerializeResultInfo *sres = rz_serialize_result_info_new();
	mu_assert_true(rz_serialize_core_load(proj_db, core, false, NULL, sres),
		"core project load should succeed");
	rz_serialize_result_info_free(sres);
	sdb_free(proj_db);
	mu_assert_true(core->cmd_diagnostics,
		"loading project must not disable cfg.cmd.diagnostics");

	// Multi-statement ERROR; OK preserves failing statement's command, args, and diagnostics
	rz_core_cmd0_rzshell(core, "s foo; s 0");
	mu_assert_eq(core->last_cmd_status, RZ_CMD_STATUS_ERROR,
		"s foo; s 0 must preserve ERROR status");
	out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_notnull(strstr(out, "\"code\":\"ERROR\""),
		"s foo; s 0 must report ERROR code");
	mu_assert_notnull(strstr(out, "\"command\":\"s\""),
		"s foo; s 0 must preserve failing command");
	mu_assert_notnull(strstr(out, "\"args\":[\"foo\"]"),
		"s foo; s 0 must preserve failing args");
	mu_assert_notnull(strstr(out, "Cannot seek to unknown address 'foo'"),
		"s foo; s 0 must preserve failing diagnostics");
	free(out);

	// Trailing OK warning must not replace an earlier failure's diagnostics
	rz_core_cmd0_rzshell(core, "s foo; zdiag_warn_ok");
	mu_assert_eq(core->last_cmd_status, RZ_CMD_STATUS_ERROR,
		"s foo; zdiag_warn_ok must preserve ERROR status");
	out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_notnull(strstr(out, "Cannot seek to unknown address 'foo'"),
		"trailing OK warning must not clobber earlier failure diagnostics");
	mu_assert_null(strstr(out, "inner-ok-warn"),
		"trailing OK warning must not leak into earlier failure diagnostics");
	free(out);

	// Trailing EXIT running a nested OK command must still preserve earlier failure diagnostics
	rz_core_cmd0_rzshell(core, "s foo; zdiag_nexit");
	mu_assert_eq(core->last_cmd_status, RZ_CMD_STATUS_ERROR,
		"s foo; zdiag_nexit must preserve ERROR status");
	out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_notnull(strstr(out, "Cannot seek to unknown address 'foo'"),
		"trailing EXIT with inner OK command must preserve earlier failure diagnostics");
	free(out);

	// cfg.json.status + cfg.cmd.diagnostics emits INVALID execution error in trailer
	rz_config_set_bool(core->config, "cfg.json.status", true);
	rz_cons_reset(core->cons);
	rz_core_cmd0_rzshell(core, "zdiag_invj");
	const char *invj_out = rz_cons_get_buffer(core->cons);
	mu_assert_notnull(strstr(invj_out, "\"code\":\"INVALID\""),
		"cfg.json.status must emit INVALID code");
	mu_assert_notnull(strstr(invj_out, "\"command\":\"zdiag_invj\""),
		"cfg.json.status must emit INVALID command name");
	mu_assert_notnull(strstr(invj_out, "Error while executing command: zdiag_invj"),
		"cfg.json.status INVALID trailer must include execution error diagnostic");

	// cfg.json.status + cfg.cmd.diagnostics emits merged nested diagnostics in trailer
	rz_cons_reset(core->cons);
	rz_core_cmd0_rzshell(core, "zdiag_mrgj");
	const char *mrgj_out = rz_cons_get_buffer(core->cons);
	mu_assert_notnull(strstr(mrgj_out, "\"code\":\"ERROR\""),
		"cfg.json.status nested failure must emit ERROR code");
	mu_assert_notnull(strstr(mrgj_out, "Cannot seek to unknown address 'foo'"),
		"cfg.json.status nested trailer must include inner diagnostic");
	mu_assert_notnull(strstr(mrgj_out, "outer-merge-diag"),
		"cfg.json.status nested trailer must include outer diagnostic");

	// Toggling cfg.cmd.diagnostics inside a JSON handler must neither drop nor double-print status
	rz_cons_reset(core->cons);
	rz_core_cmd0_rzshell(core, "zdiag_disj");
	mu_assert_false(core->cmd_diagnostics, "zdiag_disj should disable diagnostics");
	mu_assert_streq(rz_cons_get_buffer(core->cons), "{\"error\":null}\n",
		"disabling cfg.cmd.diagnostics inside a JSON handler must still print status once");

	rz_cons_reset(core->cons);
	rz_core_cmd0_rzshell(core, "zdiag_enbj");
	mu_assert_true(core->cmd_diagnostics, "zdiag_enbj should enable diagnostics");
	mu_assert_streq(rz_cons_get_buffer(core->cons), "{\"error\":null}\n",
		"enabling cfg.cmd.diagnostics inside a JSON handler must not double-print status");
	rz_config_set_bool(core->config, "cfg.json.status", false);

	// oc runs rz_core_fini() + rz_core_init() while local_capture is active:
	// observer and capture resources must be cleaned up with no stack UAF or lock leak on later logs.
	rz_core_task_sync_begin(&core->tasks);
	rz_config_set_bool(core->config, "cfg.cmd.diagnostics", true);
	mu_assert_eq(rz_core_cmd0_rzshell(core, "oc malloc://16"), RZ_CMD_STATUS_OK,
		"oc malloc://16 should succeed while diagnostics are active");
	mu_assert_null(core->cmd_capture, "oc must leave cmd_capture cleared");
	RZ_LOG_WARN("post-oc-log-check\n");

	// Re-enabling cfg.cmd.diagnostics after oc on the same command line must also clean up cleanly.
	rz_config_set_bool(core->config, "cfg.cmd.diagnostics", true);
	rz_core_cmd0_rzshell(core, "oc malloc://16; e cfg.cmd.diagnostics=true; s foo");
	mu_assert_null(core->cmd_capture, "oc with mid-line re-enable must leave cmd_capture cleared");
	out = rz_core_cmd_str_status(core, "_sj", &status);
	mu_assert_notnull(strstr(out, "Cannot seek to unknown address 'foo'"),
		"diagnostics re-enabled after oc must capture subsequent error");
	free(out);
	RZ_LOG_WARN("post-oc-reenable-log-check\n");
	rz_core_task_sync_end(&core->tasks);

	rz_core_free(core);
	mu_end;
}

static bool test_hist_push(void) {
	RzCore *core = rz_core_new();
	RzLine *line = core->cons->line;
	const char *mark = "i5824";
	const char *cmd = "echo i5824";

	rz_line_hist_add(line, cmd);
	int history_top = line->history.top;
	rz_cons_readflush(core->cons);

	free(core->cmdqueue);
	core->cmdqueue = rz_str_newf("< \\x12%s\\n", mark);
	mu_assert_notnull(core->cmdqueue, "cmdqueue should be allocated");

	mu_assert_eq(rz_core_prompt_exec(core), 0, "push_escaped prompt command should execute");
	mu_assert_eq(line->history.top, history_top, "push_escaped should not be added to history");
	mu_assert_streq(rz_line_hist_get(line, history_top), cmd, "last history entry should remain the preexisting matching command");

	const char *res = rz_line_readline(line);
	mu_assert_notnull(res, "reverse-search result should not be null");
	mu_assert_streq(res, cmd, "reverse-search should resolve to prior history, not the injector command");

	rz_cons_readflush(core->cons);
	rz_core_free(core);
	mu_end;
}

static bool test_hist_push_seq(void) {
	RzCore *core = rz_core_new();
	RzLine *line = core->cons->line;
	const char *mark = "i5824s";
	const char *cmd = "echo i5824s";

	rz_line_hist_add(line, cmd);
	int history_top = line->history.top;
	rz_cons_readflush(core->cons);

	free(core->cmdqueue);
	core->cmdqueue = rz_str_newf("echo %s; < \\x12%s\\n", mark, mark);
	mu_assert_notnull(core->cmdqueue, "cmdqueue should be allocated");

	mu_assert_eq(rz_core_prompt_exec(core), 0, "push_escaped prompt command should execute");
	mu_assert_eq(line->history.top, history_top, "command lines containing push_escaped should not be added to history");
	mu_assert_streq(rz_line_hist_get(line, history_top), cmd, "last history entry should remain the preexisting matching command");

	const char *res = rz_line_readline(line);
	mu_assert_notnull(res, "reverse-search result should not be null");
	mu_assert_streq(res, cmd, "reverse-search should resolve to prior history, not the injector command");

	rz_cons_readflush(core->cons);
	rz_core_free(core);
	mu_end;
}

static bool test_hist_push_load(void) {
	int retval = MU_PASSED;
	const char *cmd = "echo i5824l";
	const char *data = "< \\x12i5824l\\n\necho i5824l\n";
	char *old = rz_sys_getenv(RZ_SYS_HOME);
	char *home = rz_file_temp("rz5824");
	char *hist = NULL;
	char *dir = NULL;
	char *cache = NULL;
	RzCore *core = NULL;

	if (!home) {
		mu_cleanup_fail(beach, "home path should be available");
	}
	if (!rz_sys_mkdirp(home)) {
		mu_cleanup_fail(beach, "home dir should be created");
	}
	rz_sys_setenv(RZ_SYS_HOME, home);
	hist = rz_path_home_history();
	if (!hist) {
		mu_cleanup_fail(beach, "history path should be available");
	}
	dir = rz_file_dirname(hist);
	if (!dir) {
		mu_cleanup_fail(beach, "history dir should be available");
	}
	cache = rz_file_dirname(dir);
	if (!cache) {
		mu_cleanup_fail(beach, "cache dir should be available");
	}
	if (!rz_sys_mkdirp(dir)) {
		mu_cleanup_fail(beach, "history dir should be created");
	}
	if (!rz_file_dump(hist, (const ut8 *)data, (int)strlen(data), false)) {
		mu_cleanup_fail(beach, "history file should be written");
	}
	core = rz_core_new();
	if (!core) {
		mu_cleanup_fail(beach, "core should be created");
	}
	mu_assert_streq(rz_line_hist_get(core->cons->line, 1), cmd, "loaded history should keep only normal commands");
	mu_assert_null(rz_line_hist_get(core->cons->line, 2), "loaded push_escaped entry should be removed");

beach:
	rz_core_free(core);
	rz_sys_setenv(RZ_SYS_HOME, old);
	if (hist) {
		rz_file_rm(hist);
	}
	if (dir) {
		rz_file_rm(dir);
	}
	if (cache) {
		rz_file_rm(cache);
	}
	if (home) {
		rz_file_rm(home);
	}
	free(old);
	free(cache);
	free(dir);
	free(hist);
	free(home);
	mu_cleanup_end;
}

static bool test_class_vtable_lookup(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	mu_assert_true(rz_core_file_open_load(core, "malloc://8", 0, RZ_PERM_RW, true), "file");
	rz_config_set(core->config, "asm.arch", "mips");
	rz_config_set_i(core->config, "asm.bits", 32);
	rz_core_cmd0(core, "ac C; acv C 0 0 8; wx 0102030400000000");

	// The printer and the analysis target can differ when embedding Rizin.
	rz_analysis_set_big_endian(core->analysis, true);
	core->print->big_endian = false;
	RzCmdStatus status;
	char *out = rz_core_cmd_str_status(core, "acvfj 0 C", &status);
	mu_assert_eq(status, RZ_CMD_STATUS_OK, "first slot");
	mu_assert_streq_free(out, "[{\"class\":\"C\",\"vtable\":\"0\",\"addr\":16909060}]\n",
		"use the target byte order");

	core->num->value = 8;
	core->num->fvalue = 4.5;
	out = rz_core_cmd_str_status(core, "acvfj 0x10000000000000000+[2+2] C", &status);
	mu_assert_eq(status, RZ_CMD_STATUS_ERROR, "oversized offset after a bracket read");
	mu_assert_streq_free(out, "", "no slot on error");
	mu_assert_eq(core->num->value, 8, "preserve the last integer result");
	mu_assert_true(core->num->fvalue == 4.5, "preserve the last floating-point result");
	rz_core_free(core);
	mu_end;
}

static bool test_disasm_until_ret_json(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	mu_assert_true(rz_core_file_open_load(core, "malloc://64", 0, RZ_PERM_RW, true), "file");
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	rz_core_cmd0(core, "wx 90c3");
	RzStrBuf buf;
	rz_strbuf_init(&buf);
	mu_assert_true(rz_core_disasm_until_ret(core, 0, 8, RZ_OUTPUT_MODE_JSON, true, &buf), "capture JSON");
	mu_assert_streq(rz_strbuf_get(&buf), "[{\"offset\":0,\"size\":1,\"opcode\":\"nop\",\"type\":\"nop\"},{\"offset\":1,\"size\":1,\"opcode\":\"ret\",\"type\":\"ret\"}]", "path to return");
	rz_cons_push(core->cons);
	mu_assert_true(rz_core_disasm_until_ret(core, 0, 8, RZ_OUTPUT_MODE_JSON, false, NULL), "print JSON");
	char *printed = rz_str_newf("%s\n", rz_strbuf_get(&buf));
	mu_assert_streq(rz_cons_get_buffer(core->cons), printed, "console and capture agree");
	free(printed);
	rz_cons_pop(core->cons);
	rz_strbuf_set(&buf, "");
	mu_assert_true(rz_core_disasm_until_ret(core, 0, 8, RZ_OUTPUT_MODE_QUIET, true, &buf), "capture text");
	mu_assert_streq(rz_strbuf_get(&buf), "nop\nret", "quiet capture is unchanged");
	rz_strbuf_set(&buf, "prefix");
	mu_assert_true(rz_core_disasm_until_ret(core, 0, 0, RZ_OUTPUT_MODE_JSON, true, &buf), "empty path");
	mu_assert_streq(rz_strbuf_get(&buf), "prefix[]", "append instead of replacing the buffer");
	mu_assert_false(rz_core_disasm_until_ret(core, 0, -1, RZ_OUTPUT_MODE_JSON, true, &buf), "negative limit");
	mu_assert_false(rz_core_disasm_until_ret(core, 0, 1, RZ_OUTPUT_MODE_JSON, true, NULL), "missing output buffer");
	mu_assert_false(rz_core_disasm_until_ret(core, UT64_MAX, 1, RZ_OUTPUT_MODE_JSON, true, &buf), "failed decode");
	mu_assert_streq(rz_strbuf_get(&buf), "prefix[]", "failed requests append no JSON");
	rz_strbuf_fini(&buf);
	rz_core_free(core);
	mu_end;
}

static bool test_class_disassembly_json(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	mu_assert_true(rz_core_file_open_load(core, "malloc://64", 0, RZ_PERM_RW, true), "file");
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	RzBinObject *obj = rz_bin_cur_object(core->bin);
	mu_assert_notnull(obj, "bin object");
	RzCmdStatus status;
	char *out = rz_core_cmd_str_status(core, "pdkj", &status);
	mu_assert_eq(status, RZ_CMD_STATUS_ERROR, "no class");
	mu_assert_streq_free(out, "", "no output on error");

	RzBinSymbol *first = rz_bin_object_add_method(obj, "A", "first", 8, 8);
	RzBinSymbol *last = rz_bin_object_add_method(obj, "A", "last", 11, 11);
	RzBinSymbol *other = rz_bin_object_add_method(obj, "B", "other", 20, 20);
	mu_assert_notnull(first, "first method");
	mu_assert_notnull(last, "last method");
	mu_assert_notnull(other, "other class");
	first->size = last->size = other->size = 1;
	rz_core_cmd0(core, "wx 909090c3 @ 8");
	rz_core_seek(core, 20, true);
	rz_core_block_size(core, 2);
	char *expected = rz_core_cmd_str(core, "pDj 4 @ 8");
	mu_assert_notnull(expected, "reference disassembly");
	mu_assert_true(rz_str_startswith(expected, "[{"), "non-empty instruction array");
	out = rz_core_cmd_str_status(core, "pdkj", &status);
	mu_assert_eq(status, RZ_CMD_STATUS_OK, "disassemble class");
	mu_assert_streq_free(out, expected, "first class, including the gap between methods");
	free(expected);
	mu_assert_eq(core->offset, 20, "preserve seek");
	mu_assert_eq(core->blocksize, 2, "preserve block size");

	last->vaddr = UT64_MAX - 1;
	last->size = 4;
	out = rz_core_cmd_str_status(core, "pdkj", &status);
	mu_assert_eq(status, RZ_CMD_STATUS_ERROR, "wrapped method end");
	mu_assert_streq_free(out, "", "no partial JSON");
	last->vaddr = (ut64)INT_MAX + first->vaddr;
	out = rz_core_cmd_str_status(core, "pdkj", &status);
	mu_assert_eq(status, RZ_CMD_STATUS_ERROR, "range too large for the disassembler");
	mu_assert_streq_free(out, "", "no truncated disassembly");
	first->vaddr = last->vaddr = UT64_MAX;
	out = rz_core_cmd_str_status(core, "pdkj", &status);
	mu_assert_eq(status, RZ_CMD_STATUS_ERROR, "no concrete method addresses");
	mu_assert_streq_free(out, "", "no instructions from a different class");
	rz_core_free(core);
	mu_end;
}

static bool test_type_command_colors(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	const char *setup =
		"td \"struct Point { int x; const char *name; };\"; "
		"td \"union Value { int i; char c; };\"; "
		"td \"enum Mode { READ = 1, WRITE = 2 };\"; "
		"td \"typedef struct Point PointAlias;\"; "
		"td \"int process(const struct Point *p);\"";
	mu_assert_eq(rz_core_cmd0_rzshell(core, setup), RZ_CMD_STATUS_OK, "define test types");
	mu_assert_true(rz_analysis_cc_set(core->analysis, "rax example_cc(rdi, rsi)"), "calling convention");
	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "example", 0x100, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "function for type references");
	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	RzType *type = rz_type_parse_string_single(typedb->parser, "struct Point", NULL);
	mu_assert_notnull(type, "variable type");
	RzAnalysisVarStorage storage;
	rz_analysis_var_storage_init_stack(&storage, -0x10);
	RzAnalysisVar *var = rz_analysis_function_set_var(fcn, &storage, type, 0, "point");
	rz_type_free(type);
	mu_assert_notnull(var, "variable for type references");
	const struct {
		const char *cmd;
		bool colored;
	} cases[] = {
		{ "tc", true },
		{ "tc Point", true },
		{ "tcd", true },
		{ "tcd Point", true },
		{ "tsc", true },
		{ "tsc Point", true },
		{ "tsd", true },
		{ "tsd Point", true },
		{ "tuc", true },
		{ "tuc Value", true },
		{ "tud", true },
		{ "tud Value", true },
		{ "tec", true },
		{ "tec Mode", true },
		{ "ted", true },
		{ "ted Mode", true },
		{ "ttc", true },
		{ "ttc PointAlias", true },
		{ "tt PointAlias", true },
		{ "tf", true },
		{ "tf process", true },
		{ "tsl", true },
		{ "tul", true },
		{ "tcc example_cc", true },
		{ "tccl", true },
		{ "tx", true },
		{ "txf 0x100", true },
		{ "txl", false },
		{ "txg", false },
		{ "t", false },
		{ "ts", false },
		{ "tu", false },
		{ "te", false },
		{ "tt", true },
		{ "tcc", false },
		{ "tccj", false },
		{ "tj", false },
		{ "tsj", false },
		{ "tuj", false },
		{ "tej", false },
		{ "ttj", false },
		{ "tfj", false },
		{ "t Point", false },
		{ "ts Point", false },
		{ "tu Value", false },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		rz_config_set_i(core->config, "scr.color", COLOR_MODE_DISABLED);
		char *plain = rz_core_cmd_str(core, cases[i].cmd);
		mu_assert_notnull(plain, cases[i].cmd);
		mu_assert_null(strchr(plain, '\x1b'), "plain output has no escapes");
		rz_config_set_i(core->config, "scr.color", COLOR_MODE_16);
		char *colored = rz_core_cmd_str(core, cases[i].cmd);
		mu_assert_notnull(colored, cases[i].cmd);
		mu_assert_eq(strchr(colored, '\x1b') != NULL, cases[i].colored, cases[i].cmd);
		rz_str_ansi_filter(colored, NULL, NULL, -1);
		mu_assert_streq(colored, plain, cases[i].cmd);
		free(plain);
		free(colored);
	}
	rz_core_cmd0(core, "ec func_var_type red");
	char *custom = rz_core_cmd_str(core, "tc Point");
	mu_assert_notnull(custom, "custom palette output");
	mu_assert_notnull(strstr(custom, Color_RED "char" Color_RESET), "active type color");
	free(custom);
	char *source = rz_core_types_as_c(core, "Point", true);
	mu_assert_notnull(source, "C source for editor/API callers");
	mu_assert_null(strchr(source, '\x1b'), "source APIs stay uncolored");
	free(source);
	rz_core_cmd0(core, "t-*");
	char *empty = rz_core_cmd_str(core, "tc");
	mu_assert_streq_free(empty, "", "empty type listing adds no newline");
	rz_core_free(core);
	mu_end;
}

static bool visual_hexdump_shown;

static RzCmdStatus visual_hexdump_handler(RzCore *core, int argc, const char **argv) {
	visual_hexdump_shown = true;
	return RZ_CMD_STATUS_OK;
}

static bool test_visual_function_preview(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	const char *setup =
		"e scr.interactive=true; e scr.color=0; e scr.utf8=false; "
		"e scr.columns=120; e scr.rows=16; e asm.arch=x86; e asm.bits=64; "
		"on malloc://0x2001; wx c3; wx 90 @ 0x2000; "
		"af+ sparse; afb+ 0 0 1; afb+ 0 0x2000 1";
	mu_assert_eq(rz_core_cmd0_rzshell(core, setup), RZ_CMD_STATUS_OK, "sparse function");
	rz_analysis_set_gp(core->analysis, 0x12345678);
	RzCmdDesc *hexdump = rz_cmd_get_desc(core->rcmd, "pxa");
	mu_assert_notnull(hexdump, "hexdump command");
	hexdump->d.argv_data.cb = visual_hexdump_handler;
	visual_hexdump_shown = false;
	mu_assert_true(rz_cons_readpush(core->cons, "Ppqq", 4), "preview keys");
	int length;
	ut8 *output = rz_core_cmd_raw(core, "Vv", &length);
	mu_assert_notnull(output, "visual output");
	mu_assert_notnull(rz_mem_mem(output, length, (const ut8 *)"0x00002000", 10), "preview includes the distant block");
	mu_assert_true(visual_hexdump_shown, "P wraps to the last representation");
	mu_assert_eq(rz_analysis_get_gp(core->analysis), 0x12345678, "preview preserves the global pointer");
	free(output);
	rz_core_free(core);
	mu_end;
}

static size_t visual_render_count;
static bool visual_resize_preview;

static RzCmdStatus visual_preview_handler(RzCore *core, int argc, const char **argv, RzCmdStateOutput *state) {
	visual_render_count++;
	if (visual_resize_preview) {
		rz_config_set_i(core->config, "scr.rows", 20);
		visual_resize_preview = false;
	}
	rz_cons_printf(core->cons, "preview at 0x%" PFMT64x "\n", core->offset);
	return RZ_CMD_STATUS_OK;
}

static bool test_visual_preview_cache(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	const char *setup =
		"e scr.interactive=true; e scr.color=0; e scr.utf8=false; "
		"e scr.columns=120; e scr.rows=16; e asm.arch=x86; e asm.bits=64; "
		"on malloc://16 0x100000000; s 0x100000000; af+ first; "
		"on malloc://16 0x200000000; s 0x200000000; af+ second; s 0x100000000";
	mu_assert_eq(rz_core_cmd0_rzshell(core, setup), RZ_CMD_STATUS_OK, "64-bit functions");
	RzCmdDesc *preview = rz_cmd_desc_get_exec(rz_cmd_get_desc(core->rcmd, "pdr"));
	mu_assert_notnull(preview, "function preview command");
	preview->d.argv_state_data.cb = visual_preview_handler;
	visual_render_count = 0;
	const struct {
		const char *keys;
		size_t renders;
		bool resize;
	} cases[] = {
		{ "\tjjkk\tqq", 1, false },
		{ "qq", 2, false },
		{ "jkqq", 5, false },
		{ "\tk\tqq", 7, true },
		{ ":e asm.bytes=true\n\nqq", 9, false },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		visual_resize_preview = cases[i].resize;
		mu_assert_true(rz_cons_readpush(core->cons, cases[i].keys, strlen(cases[i].keys)), "preview keys");
		char *output = rz_core_cmd_str(core, "Vv");
		mu_assert_notnull(output, "visual output");
		free(output);
		mu_assert_eq(visual_render_count, cases[i].renders, "reuse only the current function preview");
	}
	rz_core_free(core);
	mu_end;
}

static bool test_visual_graph_previews(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	mu_assert_eq(rz_core_cmd0_rzshell(core,
			     "e scr.interactive=true; e scr.color=0; e scr.utf8=false; "
			     "e scr.columns=120; e scr.rows=16; e asm.arch=x86; e asm.bits=64; "
			     "on malloc://512 0x1000; s 0x1000; af+ wide"),
		RZ_CMD_STATUS_OK, "graph setup");
	// A branching graph puts its entry beyond the leftmost preview viewport.
	for (int i = 0; i < 31; i++) {
		ut64 addr = 0x1000 + i * 16;
		ut64 jump = i < 15 ? 0x1000 + (2 * i + 1) * 16 : UT64_MAX;
		ut64 fail = i < 15 ? 0x1000 + (2 * i + 2) * 16 : UT64_MAX;
		rz_core_cmdf(core, "wx c3 @ 0x%" PFMT64x, addr);
		rz_core_cmdf(core, "afb+ 0x1000 0x%" PFMT64x " 1 0x%" PFMT64x " 0x%" PFMT64x,
			addr, jump, fail);
	}
	for (int mode = 0; mode < 6; mode++) {
		if (mode) {
			mu_assert_true(rz_cons_readpush(core->cons, "pqq", 3), "next mode");
			free(rz_core_cmd_str(core, "Vv"));
		}
		mu_assert_true(rz_cons_readpush(core->cons, "qq", 2), "reenter mode");
		int length;
		ut8 *output = rz_core_cmd_raw(core, "Vv", &length);
		mu_assert_notnull(output, "preview output");
		if (mode == 2 || mode == 3) {
			const char *title = "|  0x1000";
			mu_assert_notnull(rz_mem_mem(output, length, (const ut8 *)title, strlen(title)),
				"graph entry is visible in the preview");
		}
		free(output);
	}
	rz_core_free(core);
	mu_end;
}

static bool test_type_and_signature_cmd_status(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");

	mu_assert_eq(rz_core_cmd0_rzshell(core, "e asm.arch=x86; e asm.bits=64; o malloc://64"),
		RZ_CMD_STATUS_OK, "setup");

	mu_assert_eq(rz_core_cmd0_rzshell(core, "tos /nonexistent_rz_dir_xyz/missing.sdb"),
		RZ_CMD_STATUS_ERROR, "tos returns ERROR on missing sdb");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "td \"\""),
		RZ_CMD_STATUS_ERROR, "td returns ERROR on empty input");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "td \"struct broken {{{ \""),
		RZ_CMD_STATUS_ERROR, "td returns ERROR on invalid C syntax");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "td \"struct rz_test_ok { int a; }\""),
		RZ_CMD_STATUS_OK, "td returns OK on valid C struct");

	mu_assert_eq(rz_core_cmd0_rzshell(core, "af+ test_fn; afb+ 0 0 1"),
		RZ_CMD_STATUS_OK, "create function");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "afs \"not a valid signature (((\" @ 0"),
		RZ_CMD_STATUS_ERROR, "afs returns ERROR on invalid signature");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "afs \"int test_fn(int x)\" @ 0"),
		RZ_CMD_STATUS_OK, "afs returns OK on valid signature");

	rz_core_free(core);
	mu_end;
}

static bool test_il_step_max_and_status(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");

	mu_assert_eq(rz_core_cmd0_rzshell(core,
			     "e asm.arch=x86; e asm.bits=64; o malloc://64"),
		RZ_CMD_STATUS_OK, "setup");

	// RzIL error status before VM init
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aezs"), RZ_CMD_STATUS_ERROR, "aezs fails without VM");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aezse"), RZ_CMD_STATUS_ERROR, "aezse fails without VM");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aezsu 0x10"), RZ_CMD_STATUS_ERROR, "aezsu fails without VM");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aezsue 0x10"), RZ_CMD_STATUS_ERROR, "aezsue fails without VM");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aezv rax 1"), RZ_CMD_STATUS_ERROR, "aezv set fails without VM");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aezv"), RZ_CMD_STATUS_ERROR, "aezv status fails without VM");

	// RzIL invalid reg and bounded loop via rzil.step.max
	mu_assert_eq(rz_core_cmd0_rzshell(core, "e io.cache=true; wx ebfe @ 0x10; s 0x10; aezi"),
		RZ_CMD_STATUS_OK, "aezi init on eb fe loop");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aezv no_such_register 0x42"),
		RZ_CMD_STATUS_ERROR, "aezv fails on unknown register");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aezv rax 0x42"),
		RZ_CMD_STATUS_OK, "aezv succeeds on rax");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aezs 0"),
		RZ_CMD_STATUS_OK, "aezs 0 is a no-op");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "e rzil.step.max=3; aezsu 0x100"),
		RZ_CMD_STATUS_ERROR, "aezsu stops and fails when exceeding rzil.step.max");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "e rzil.step.max=2; aezsue 0x100"),
		RZ_CMD_STATUS_ERROR, "aezsue stops and fails when exceeding rzil.step.max");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "wx 909090 @ 0x20; s 0x20; aezi; e rzil.step.max=2"),
		RZ_CMD_STATUS_OK, "aezi init on nops");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aezsue 0x22"),
		RZ_CMD_STATUS_OK, "aezsue succeeds when reaching target PC at exact rzil.step.max");
	mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "rip"), 0x22,
		"aezsue stops at target PC");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "s 0x20; aezi; e rzil.step.max=1; aezsu 0x22"),
		RZ_CMD_STATUS_ERROR, "aezsu fails when target PC requires more than rzil.step.max steps");
	mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "rip"), 0x21,
		"aezsu executes exactly rzil.step.max steps before stopping");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "s 0x20; aezi; e rzil.step.max=0; aezsu 0x22"),
		RZ_CMD_STATUS_OK, "aezsu succeeds with rzil.step.max=0 (unlimited)");
	mu_assert_eq(rz_reg_getv(rz_analysis_get_reg(core->analysis), "rip"), 0x22,
		"aezsu reaches target PC when unlimited");

	rz_core_free(core);
	mu_end;
}

static bool test_project_save_error_status(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");

	mu_assert_eq(rz_core_cmd0_rzshell(core, "Ps /nonexistent_rz_dir_xyz/bad/project.rzdb"),
		RZ_CMD_STATUS_ERROR, "Ps returns ERROR on failed save");

	rz_core_free(core);
	mu_end;
}

static bool test_bin_prefix_auto_and_ownership(void) {
	char *tmp_path = rz_file_temp("rz-binprefix");
	mu_assert_notnull(tmp_path, "temp path");
	const ut8 payload[] = { 0x90, 0x90, 0x90, 0xc3 };
	mu_assert_true(rz_file_dump(tmp_path, payload, (int)sizeof(payload), false), "dump temp file");

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");

	// Without a loaded binary, bin.prefix=auto must fail cleanly.
	rz_config_set(core->config, "bin.prefix", "initial");
	mu_assert_streq(core->bin->prefix, "initial", "initial custom prefix");
	mu_assert_null(rz_config_set(core->config, "bin.prefix", "auto"), "auto fails without bin->file");
	mu_assert_streq(core->bin->prefix, "initial", "existing prefix remains valid after failed auto");

	mu_assert_true(rz_core_file_open_load(core, tmp_path, 0, RZ_PERM_R, false), "open temp file");
	mu_assert_notnull(core->bin->file, "bin->file set");
	char *orig_file = rz_str_dup(core->bin->file);
	mu_assert_notnull(orig_file, "dup orig_file");

	mu_assert_notnull(rz_config_set(core->config, "bin.prefix", "auto"), "bin.prefix=auto succeeds");
	mu_assert_streq(core->bin->file, orig_file, "bin->file must not be mutated in place");
	mu_assert_notnull(core->bin->prefix, "bin->prefix populated");
	mu_assert_true(RZ_STR_ISNOTEMPTY(core->bin->prefix), "bin->prefix non-empty");
	mu_assert_null(strchr(core->bin->prefix, '/'), "bin->prefix is basename without path separator");

	mu_assert_notnull(rz_config_set(core->config, "bin.prefix", ""), "clearing bin.prefix succeeds");
	mu_assert_null(core->bin->prefix, "clearing bin.prefix sets NULL");

	free(orig_file);
	rz_core_free(core);
	rz_file_rm(tmp_path);
	free(tmp_path);
	mu_end;
}

static bool test_reopen_core_ooc(void) {
	char *tmp_path = rz_file_temp("rz-ooc");
	mu_assert_notnull(tmp_path, "temp path");
	const ut8 payload[] = { 0x90, 0x90, 0x90, 0xc3 };
	mu_assert_true(rz_file_dump(tmp_path, payload, (int)sizeof(payload), false), "dump temp file");

	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	mu_assert_true(rz_core_file_open_load(core, tmp_path, 0, RZ_PERM_R, false), "open temp file");
	mu_assert_notnull(core->io->desc, "io desc");
	mu_assert_streq(core->io->desc->uri, tmp_path, "initial uri");

	// Reopening via ooc calls rz_core_fini(core) before rz_core_file_open(); must not UAF desc->uri.
	rz_core_task_sync_begin(&core->tasks);
	mu_assert_eq(rz_core_cmd0_rzshell(core, "ooc"), RZ_CMD_STATUS_OK, "ooc succeeds without UAF");
	mu_assert_notnull(core->io->desc, "io desc after ooc");
	mu_assert_streq(core->io->desc->uri, tmp_path, "uri preserved after ooc");
	rz_core_task_sync_end(&core->tasks);

	rz_core_free(core);
	rz_file_rm(tmp_path);
	free(tmp_path);
	mu_end;
}

static bool test_serialize_core_config_exclude_load(void) {
	RzCore *src_core = rz_core_new();
	mu_assert_notnull(src_core, "src_core");

	Sdb *db = sdb_new0();
	mu_assert_notnull(db, "db");
	rz_serialize_core_save(db, src_core, NULL);
	rz_core_free(src_core);

	Sdb *cfg_db = sdb_ns(db, "config", false);
	mu_assert_notnull(cfg_db, "config ns");

	// Non-excluded config key must still load normally.
	sdb_set(cfg_db, "asm.bits", "32");

	// Security-sensitive config keys must NOT be applied from serialized project data.
	static const struct {
		const char *key;
		const char *malicious;
	} excluded_cases[] = {
		{ "cmd.prompt", "!id" },
		{ "cmd.open", "!id" },
		{ "cmd.load", "!id" },
		{ "cmd.hit", "!id" },
		{ "cmd.bp", "!id" },
		{ "cmd.onsyscall", "!id" },
		{ "cmd.fcn.new", "!id" },
		{ "cmd.fcn.delete", "!id" },
		{ "cmd.fcn.rename", "!id" },
		{ "cmd.visual", "!id" },
		{ "cmd.vprompt", "!id" },
		{ "cmd.cprompt", "!id" },
		{ "cmd.gprompt", "!id" },
		{ "cmd.stack", "!id" },
		{ "cmd.times", "!id" },
		{ "cmd.esil.step", "!id" },
		{ "cmd.esil.intr", "!id" },
		{ "cfg.shell", "false" },
		{ "scr.pager", "/bin/sh" },
		{ "scr.maxbuf", "4096" },
		{ "scr.tee", "/tmp/pwned" },
		{ "cfg.headless", "true" },
		{ "dbg.profile", "/tmp/evil.rr2" },
		{ "pdb.server", "http://127.0.0.1:9999/symbols" },
		{ "pdb.autoload", "true" },
		{ "bin.libs", "true" },
		{ "bin.dbginfo.debuginfod", "true" },
		{ "bin.dbginfo.debuginfod_urls", "http://127.0.0.1:9999/" },
		{ "bin.dbginfo.dwo_path", "/tmp/evil.dwo" },
		{ "http.bind", "0.0.0.0" },
		{ "http.browser", "/bin/sh" },
		{ "http.cors", "true" },
		{ "http.upload", "true" },
	};

	for (size_t i = 0; i < RZ_ARRAY_SIZE(excluded_cases); i++) {
		sdb_set(cfg_db, excluded_cases[i].key, excluded_cases[i].malicious);
	}

	RzCore *dst_core = rz_core_new();
	mu_assert_notnull(dst_core, "dst_core");

	char *defaults[RZ_ARRAY_SIZE(excluded_cases)];
	for (size_t i = 0; i < RZ_ARRAY_SIZE(excluded_cases); i++) {
		defaults[i] = rz_config_get_as_string(dst_core->config, excluded_cases[i].key);
		mu_assert_notnull(defaults[i], excluded_cases[i].key);
		mu_assert_true(RZ_STR_NE(defaults[i], excluded_cases[i].malicious), excluded_cases[i].key);
	}

	mu_assert_true(rz_serialize_core_load(db, dst_core, false, NULL, NULL), "rz_serialize_core_load");
	mu_assert_eq(rz_config_get_i(dst_core->config, "asm.bits"), 32, "non-excluded key loaded");

	for (size_t i = 0; i < RZ_ARRAY_SIZE(excluded_cases); i++) {
		char *after = rz_config_get_as_string(dst_core->config, excluded_cases[i].key);
		mu_assert_notnull(after, excluded_cases[i].key);
		mu_assert_streq(after, defaults[i], excluded_cases[i].key);
		free(after);
		free(defaults[i]);
	}

	sdb_free(db);
	rz_core_free(dst_core);
	mu_end;
}

static bool test_rz_color_env(void) {
	char *orig = rz_sys_getenv("RZ_COLOR");

	rz_sys_setenv("RZ_COLOR", NULL);
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core unset RZ_COLOR");
	mu_assert_eq(rz_config_get_i(core->config, "scr.color"), COLOR_MODE_16, "unset RZ_COLOR enables color");
	mu_assert_true((core->print->flags & RZ_PRINT_FLAGS_COLOR) != 0, "unset RZ_COLOR sets print color flag");
	rz_core_free(core);

	rz_sys_setenv("RZ_COLOR", "");
	core = rz_core_new();
	mu_assert_notnull(core, "core empty RZ_COLOR");
	mu_assert_eq(rz_config_get_i(core->config, "scr.color"), COLOR_MODE_16, "empty RZ_COLOR leaves color enabled");
	rz_core_free(core);

	rz_sys_setenv("RZ_COLOR", "0");
	core = rz_core_new();
	mu_assert_notnull(core, "core RZ_COLOR=0");
	mu_assert_eq(rz_config_get_i(core->config, "scr.color"), COLOR_MODE_DISABLED, "RZ_COLOR=0 disables color");
	mu_assert_true((core->print->flags & RZ_PRINT_FLAGS_COLOR) == 0, "RZ_COLOR=0 clears print color flag");
	rz_core_free(core);

	rz_sys_setenv("RZ_COLOR", "2");
	core = rz_core_new();
	mu_assert_notnull(core, "core RZ_COLOR=2");
	mu_assert_eq(rz_config_get_i(core->config, "scr.color"), COLOR_MODE_256, "RZ_COLOR=2 sets 256-color mode");
	rz_core_free(core);

	rz_sys_setenv("RZ_COLOR", "3");
	core = rz_core_new();
	mu_assert_notnull(core, "core RZ_COLOR=3");
	mu_assert_eq(rz_config_get_i(core->config, "scr.color"), COLOR_MODE_16M, "RZ_COLOR=3 sets truecolor mode");
	rz_core_free(core);

	rz_sys_setenv("RZ_COLOR", orig);
	free(orig);
	mu_end;
}

static size_t nested_reentrant_calls;
static bool nested_reentrant_ok;

static RzCmdStatus nested_reentrant_handler(RzCore *core, int argc, const char **argv) {
	nested_reentrant_calls++;
	if (core->rcmd->ts_parser) {
		nested_reentrant_ok = false;
		return RZ_CMD_STATUS_ERROR;
	}
	if (argc > 1 && atoi(argv[1]) > 0) {
		char *sub = rz_str_newf("%s %d", argv[0], atoi(argv[1]) - 1);
		if (!sub) {
			nested_reentrant_ok = false;
			return RZ_CMD_STATUS_ERROR;
		}
		char *out = rz_core_cmd_str(core, sub);
		free(sub);
		if (RZ_STR_NE(out, "0x3\n")) {
			free(out);
			nested_reentrant_ok = false;
			return RZ_CMD_STATUS_ERROR;
		}
		rz_cons_print(core->cons, out);
		free(out);
		return RZ_CMD_STATUS_OK;
	}
	char *val = rz_core_cmd_str(core, "%v 1+2");
	if (!val) {
		nested_reentrant_ok = false;
		return RZ_CMD_STATUS_ERROR;
	}
	rz_cons_print(core->cons, val);
	free(val);
	return RZ_CMD_STATUS_OK;
}

static bool test_tsparser_reuse_and_nested_reentrancy(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");

	RzCmdDesc *root = rz_cmd_get_root(core->rcmd);
	RzCmdDesc *cd = rz_cmd_desc_argv_new(core->rcmd, root, "rz_test_nested", nested_reentrant_handler, &string_help);
	mu_assert_notnull(cd, "register nested test cmd");

	// Repeated top-level commands reuse core->rcmd->ts_parser cleanly
	for (int i = 0; i < 16; i++) {
		char *out = rz_core_cmd_str(core, "%v 40+2");
		mu_assert_streq_free(out, "0x2a\n", "repeated top-level command");
		mu_assert_notnull(core->rcmd->ts_parser, "ts_parser cached on RzCmd after command");
	}

	// Exercise the RZ_LOGLVL_DEBUG s-expr logging path in core_cmd_tsrzcmd()
	RzLogLevel old_level = rz_log_get_level();
	rz_log_set_level(RZ_LOGLVL_DEBUG);
	char *dbg_out = rz_core_cmd_str(core, "%v 1+1");
	rz_log_set_level(old_level);
	mu_assert_streq_free(dbg_out, "0x2\n", "command succeeds with RZ_LOGLVL_DEBUG");

	// Nested rz_core_cmd_str re-entrancy (4 levels deep)
	nested_reentrant_calls = 0;
	nested_reentrant_ok = true;
	char *nested_out = rz_core_cmd_str(core, "rz_test_nested 3");
	mu_assert_streq_free(nested_out, "0x3\n", "nested reentrant cmd output");
	mu_assert_true(nested_reentrant_ok, "nested reentrant handler invariants held");
	mu_assert_eq(nested_reentrant_calls, 4, "4 nested handler invocations ran");
	mu_assert_notnull(core->rcmd->ts_parser, "ts_parser cached after nested recursion");

	// Nested macros + `.()` invocation + trailing command
	mu_assert_eq(rz_core_cmd0_rzshell(core, "(inner a; %v ${a}+5); (outer x; .(inner ${x}); %v ${x}+10)"),
		RZ_CMD_STATUS_OK, "define nested macros");
	char *macro_out = rz_core_cmd_str(core, ".(outer 7); %v 1+1");
	mu_assert_streq_free(macro_out, "0xc\n0x11\n0x2\n", "nested macro and command interpretation output");
	mu_assert_notnull(core->rcmd->ts_parser, "ts_parser cached after macros");

	// `oc =` destroys and recreates core->rcmd mid-script; verify frame parser stays independent
	rz_core_task_sync_begin(&core->tasks);
	RzCmdStatus oc_status = rz_core_cmd0_rzshell(core, "oc =; %v 6*7");
	rz_core_task_sync_end(&core->tasks);
	mu_assert_eq(oc_status, RZ_CMD_STATUS_OK, "trailing command survives oc recreating core->rcmd");
	mu_assert_eq(core->num->value, 42, "trailing expression evaluated after oc");
	mu_assert_null(rz_cmd_get_desc(core->rcmd, "rz_test_nested"), "oc recreated core->rcmd");
	mu_assert_notnull(core->rcmd->ts_parser, "new RzCmd caches its own ts_parser");

	rz_core_free(core);
	mu_end;
}

static bool test_analysis_in_noncode(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");

	RzAnalysisOptions *opt = rz_analysis_get_options(core->analysis);
	mu_assert_notnull(opt, "analysis options");

	mu_assert_true(rz_config_set_string(core->config, "analysis.in", "io.maps"), "set analysis.in=io.maps");
	mu_assert_true(opt->noncode, "io.maps sets noncode=true");

	mu_assert_true(rz_config_set_string(core->config, "analysis.in", "io.maps.x"), "set analysis.in=io.maps.x");
	mu_assert_false(opt->noncode, "io.maps.x sets noncode=false");

	mu_assert_true(rz_config_set_string(core->config, "analysis.in", "code"), "set analysis.in=code");
	mu_assert_false(opt->noncode, "code keeps noncode=false");

	mu_assert_true(rz_config_set_string(core->config, "analysis.in", "dbg.program"), "set analysis.in=dbg.program");
	mu_assert_false(opt->noncode, "dbg.program keeps noncode=false");

	rz_core_free(core);
	mu_end;
}

static bool test_callgraph_shortest_path(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "on malloc://0x1000"), RZ_CMD_STATUS_OK, "open malloc");

	// Build a callgraph with two routes (entry0->f1->f2->target and entry0->short_hop->target),
	// a cycle (f1<->f2), and an isolated unreachable function.
	RzAnalysisFunction *entry = rz_analysis_create_function(core->analysis, "entry0", 0x100, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *f1 = rz_analysis_create_function(core->analysis, "f1", 0x200, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *f2 = rz_analysis_create_function(core->analysis, "f2", 0x300, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *short_hop = rz_analysis_create_function(core->analysis, "short_hop", 0x400, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *target = rz_analysis_create_function(core->analysis, "target", 0x500, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *isolated = rz_analysis_create_function(core->analysis, "isolated", 0x600, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_true(entry && f1 && f2 && short_hop && target && isolated, "create functions");

	RzAnalysisBlock *bbs[6] = {
		rz_analysis_create_block(core->analysis, 0x100, 0x20),
		rz_analysis_create_block(core->analysis, 0x200, 0x20),
		rz_analysis_create_block(core->analysis, 0x300, 0x20),
		rz_analysis_create_block(core->analysis, 0x400, 0x20),
		rz_analysis_create_block(core->analysis, 0x500, 0x20),
		rz_analysis_create_block(core->analysis, 0x600, 0x20),
	};
	RzAnalysisFunction *fcns[6] = { entry, f1, f2, short_hop, target, isolated };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(bbs); i++) {
		mu_assert_notnull(bbs[i], "create block");
		rz_analysis_block_set_op_offset(bbs[i], 0, 0);
		rz_analysis_block_set_op_offset(bbs[i], 1, 4);
		rz_analysis_block_set_op_offset(bbs[i], 2, 8);
		bbs[i]->ninstr = 3;
		rz_analysis_function_add_block(fcns[i], bbs[i]);
		rz_analysis_block_unref(bbs[i]);
	}

	rz_analysis_xrefs_set(core->analysis, 0x104, 0x200, RZ_ANALYSIS_XREF_TYPE_CALL);
	rz_analysis_xrefs_set(core->analysis, 0x204, 0x300, RZ_ANALYSIS_XREF_TYPE_CALL);
	rz_analysis_xrefs_set(core->analysis, 0x304, 0x200, RZ_ANALYSIS_XREF_TYPE_CALL); // cycle f2 -> f1
	rz_analysis_xrefs_set(core->analysis, 0x308, 0x500, RZ_ANALYSIS_XREF_TYPE_CALL);
	rz_analysis_xrefs_set(core->analysis, 0x108, 0x400, RZ_ANALYSIS_XREF_TYPE_CALL);
	rz_analysis_xrefs_set(core->analysis, 0x404, 0x500, RZ_ANALYSIS_XREF_TYPE_CODE); // tail call

	// Shortest path chooses 2-hop route (entry0 -> short_hop -> target) over 3-hop route
	RzPVector *path = rz_core_analysis_callgraph_shortest_path(core, 0x100, 0x500);
	mu_assert_notnull(path, "shortest path found");
	mu_assert_eq(rz_pvector_len(path), 3, "shortest path has 3 nodes (2 hops)");
	mu_assert_eq(((RzAnalysisFunction *)rz_pvector_at(path, 0))->addr, 0x100, "hop 0 is entry0");
	mu_assert_eq(((RzAnalysisFunction *)rz_pvector_at(path, 1))->addr, 0x400, "hop 1 is short_hop");
	mu_assert_eq(((RzAnalysisFunction *)rz_pvector_at(path, 2))->addr, 0x500, "hop 2 is target");
	rz_pvector_free(path);

	// Self path (0 hops)
	path = rz_core_analysis_callgraph_shortest_path(core, 0x200, 0x200);
	mu_assert_notnull(path, "self path found");
	mu_assert_eq(rz_pvector_len(path), 1, "self path has 1 node");
	rz_pvector_free(path);

	// Unreachable function returns NULL even in presence of cycles
	mu_assert_null(rz_core_analysis_callgraph_shortest_path(core, 0x100, 0x600), "isolated is unreachable");
	mu_assert_null(rz_core_analysis_callgraph_shortest_path(core, 0x900, 0x500), "missing src returns NULL");

	// Entry reachability (fallback entry0)
	path = rz_core_analysis_callgraph_entry_path(core, 0x500);
	mu_assert_notnull(path, "entry path found");
	mu_assert_eq(rz_pvector_len(path), 3, "entry path len 3");
	rz_pvector_free(path);

	// CLI command JSON and standard outputs
	char *out = rz_core_cmd_str(core, "agpj 0x100 0x500");
	mu_assert_streq_free(out,
		"{\"reachable\":true,\"source\":{\"address\":256,\"name\":\"entry0\"},\"target\":{\"address\":1280,\"name\":\"target\"},\"hops\":2,\"path\":[{\"address\":256,\"name\":\"entry0\"},{\"address\":1024,\"name\":\"short_hop\"},{\"address\":1280,\"name\":\"target\"}]}\n",
		"agpj explicit src dst");

	out = rz_core_cmd_str(core, "agp 0x100 0x500");
	mu_assert_streq_free(out, "0x00000100 entry0 -> 0x00000400 short_hop -> 0x00000500 target\n", "agp standard output");

	out = rz_core_cmd_str(core, "agpj @ 0x500");
	mu_assert_streq_free(out,
		"{\"reachable\":true,\"source\":{\"address\":256,\"name\":\"entry0\"},\"target\":{\"address\":1280,\"name\":\"target\"},\"hops\":2,\"path\":[{\"address\":256,\"name\":\"entry0\"},{\"address\":1024,\"name\":\"short_hop\"},{\"address\":1280,\"name\":\"target\"}]}\n",
		"agpj entry reachability");

	out = rz_core_cmd_str(core, "agpj 0x100 0x600");
	mu_assert_streq_free(out,
		"{\"reachable\":false,\"source\":{\"address\":256,\"name\":\"entry0\"},\"target\":{\"address\":1536,\"name\":\"isolated\"},\"hops\":-1,\"path\":[]}\n",
		"agpj unreachable JSON");

	out = rz_core_cmd_str(core, "agp 0x100 0x600");
	mu_assert_streq_free(out, "No callgraph path found to 0x00000600 (isolated)\n", "agp unreachable text");

	mu_assert_eq(rz_core_cmd0_rzshell(core, "agp 0x900 0x500"), RZ_CMD_STATUS_ERROR, "invalid src errors");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "agp 0x100 0x900"), RZ_CMD_STATUS_ERROR, "invalid dst errors");

	rz_core_free(core);
	mu_end;
}

static bool test_function_summary_cmd(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "on malloc://0x1000"), RZ_CMD_STATUS_OK, "open malloc");

	RzAnalysisFunction *caller = rz_analysis_create_function(core->analysis, "entry0", 0x100, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *target = rz_analysis_create_function(core->analysis, "worker", 0x200, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *imp = rz_analysis_create_function(core->analysis, "sym.imp.puts", 0x300, RZ_ANALYSIS_FCN_TYPE_IMP);
	mu_assert_true(caller && target && imp, "create functions");

	RzAnalysisBlock *bbs[3] = {
		rz_analysis_create_block(core->analysis, 0x100, 0x20),
		rz_analysis_create_block(core->analysis, 0x200, 0x30),
		rz_analysis_create_block(core->analysis, 0x300, 0x10),
	};
	RzAnalysisFunction *fcns[3] = { caller, target, imp };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(bbs); i++) {
		mu_assert_notnull(bbs[i], "create block");
		rz_analysis_block_set_op_offset(bbs[i], 0, 0);
		rz_analysis_block_set_op_offset(bbs[i], 1, 8);
		rz_analysis_block_set_op_offset(bbs[i], 2, 16);
		bbs[i]->ninstr = 3;
		rz_analysis_function_add_block(fcns[i], bbs[i]);
		rz_analysis_block_unref(bbs[i]);
	}

	rz_analysis_xrefs_set(core->analysis, 0x108, 0x200, RZ_ANALYSIS_XREF_TYPE_CALL);
	rz_analysis_xrefs_set(core->analysis, 0x208, 0x300, RZ_ANALYSIS_XREF_TYPE_CALL);
	rz_analysis_xrefs_set(core->analysis, 0x210, 0x400, RZ_ANALYSIS_XREF_TYPE_DATA);
	rz_meta_set(core->analysis, RZ_META_TYPE_STRING, 0x400, 12, "hello world");

	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	RzType *int_type = rz_type_parse_string_single(typedb->parser, "int", NULL);
	mu_assert_notnull(int_type, "int type");
	RzAnalysisVarStorage storage;
	rz_analysis_var_storage_init_stack(&storage, -0x8);
	RzAnalysisVar *var = rz_analysis_function_set_var(target, &storage, int_type, 0, "local_x");
	rz_type_free(int_type);
	mu_assert_notnull(var, "local var");

	// JSON output contains metadata, callers, callees, imports, strings, and vars in one call
	char *out = rz_core_cmd_str(core, "afiSj @ 0x200");
	mu_assert_notnull(out, "afiSj output");
	RzJson *js = rz_json_parse(out);
	mu_assert_notnull(js, "afiSj parses as valid JSON");
	const RzJson *jaddr = rz_json_get(js, "address");
	const RzJson *jname = rz_json_get(js, "name");
	const RzJson *jnbbs = rz_json_get(js, "nbbs");
	mu_assert_true(jaddr && jname && jnbbs, "core metadata fields present");
	mu_assert_eq(jaddr->num.u_value, 0x200, "address");
	mu_assert_streq(jname->str_value, "worker", "name");
	mu_assert_eq(jnbbs->num.u_value, 1, "nbbs");
	const RzJson *callers = rz_json_get(js, "callers");
	mu_assert_notnull(callers, "callers array");
	const RzJson *c0 = rz_json_get(rz_json_item(callers, 0), "name");
	mu_assert_true(c0 && !strcmp(c0->str_value, "entry0"), "caller entry0");
	const RzJson *callees = rz_json_get(js, "callees");
	mu_assert_notnull(callees, "callees array");
	const RzJson *ce0 = rz_json_get(rz_json_item(callees, 0), "name");
	mu_assert_true(ce0 && !strcmp(ce0->str_value, "sym.imp.puts"), "callee puts");
	const RzJson *imports = rz_json_get(js, "imports");
	mu_assert_notnull(imports, "imports array");
	const RzJson *imp0 = rz_json_get(rz_json_item(imports, 0), "name");
	mu_assert_true(imp0 && !strcmp(imp0->str_value, "sym.imp.puts"), "import puts");
	const RzJson *strings = rz_json_get(js, "strings");
	mu_assert_notnull(strings, "strings array");
	const RzJson *s0 = rz_json_get(rz_json_item(strings, 0), "value");
	mu_assert_true(s0 && !strcmp(s0->str_value, "hello world"), "referenced string");
	const RzJson *vars = rz_json_get(js, "vars");
	mu_assert_notnull(vars, "vars array");
	const RzJson *v0 = rz_json_get(rz_json_item(vars, 0), "name");
	mu_assert_true(v0 && !strcmp(v0->str_value, "local_x"), "local var name");
	rz_json_free(js);
	free(out);

	// Standard output contains key sections
	out = rz_core_cmd_str(core, "afiS @ 0x200");
	mu_assert_notnull(out, "afiS standard output");
	mu_assert_notnull(strstr(out, "name: worker"), "std name");
	mu_assert_notnull(strstr(out, "callers (1):"), "std callers");
	mu_assert_notnull(strstr(out, "imports (1):"), "std imports");
	mu_assert_notnull(strstr(out, "hello world"), "std string");
	mu_assert_notnull(strstr(out, "local_x"), "std var");
	free(out);

	// Missing function returns RZ_CMD_STATUS_ERROR
	mu_assert_eq(rz_core_cmd0_rzshell(core, "afiS @ 0x800"), RZ_CMD_STATUS_ERROR, "missing function errors");

	rz_core_free(core);
	mu_end;
}

#define SS_IMG_BASE 0x1000
#define SS_IMG_SIZE 0x400

static bool stack_strings_contains(const RzPVector /*<RzCoreStackString *>*/ *items, const char *needle, bool expect_bp, RzStrEnc expect_enc) {
	void **it;
	rz_pvector_foreach (items, it) {
		const RzCoreStackString *ss = (const RzCoreStackString *)*it;
		if (RZ_STR_EQ(ss->string, needle) && ss->is_bp == expect_bp && ss->encoding == expect_enc) {
			return true;
		}
	}
	return false;
}

bool test_stack_strings_x86_64_and_wide(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x400", RZ_PERM_RWX, SS_IMG_BASE);
	mu_assert_notnull(cf, "open malloc://0x400");
	rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, SS_IMG_BASE, SS_IMG_SIZE);
	rz_config_set_string(core->config, "asm.arch", "x86");
	rz_config_set_integer(core->config, "asm.bits", 64);

	ut8 img[SS_IMG_SIZE];
	memset(img, 0x90, sizeof(img));

	// Function 1 at 0x1000:
	// movabs rax, 0x32336c656e72656b ("kernel32")
	// mov qword [rbp - 0x10], rax
	// mov dword [rbp - 0x08], 0x6c6c642e (".dll")
	// xor eax, eax
	// mov byte [rbp - 0x04], al
	// mov eax, 0x70617274 ^ 0x11111111 ("trap" ^ 0x11111111 = 0x61706365)
	// xor eax, 0x11111111
	// mov dword [rbp - 0x20], eax
	// mov eax, 0x0065646f
	// mov dword [rbp - 0x1c], eax
	// ret
	const ut8 fcn1_code[] = {
		0x48, 0xb8, 'k', 'e', 'r', 'n', 'e', 'l', '3', '2',
		0x48, 0x89, 0x45, 0xf0,
		0xc7, 0x45, 0xf8, '.', 'd', 'l', 'l',
		0x31, 0xc0,
		0x88, 0x45, 0xfc,
		0xb8, 't' ^ 0x11, 'r' ^ 0x11, 'a' ^ 0x11, 'p' ^ 0x11,
		0x35, 0x11, 0x11, 0x11, 0x11,
		0x89, 0x45, 0xe0,
		0xb8, 'o', 'd', 'e', 0x00,
		0x89, 0x45, 0xe4,
		0xc3
	};
	memcpy(img + 0x00, fcn1_code, sizeof(fcn1_code));

	// Function 2 at 0x1100: UTF-16LE wide stack string L"hello" via word stores
	// + SP-relative string via sub rsp, 0x20; mov dword [rsp], "abcd"; mov dword [rsp+4], "efgh"; add rsp, 0x20; ret
	const ut8 fcn2_code[] = {
		0x66, 0xc7, 0x45, 0xe0, 'h', 0x00,
		0x66, 0xc7, 0x45, 0xe2, 'e', 0x00,
		0x66, 0xc7, 0x45, 0xe4, 'l', 0x00,
		0x66, 0xc7, 0x45, 0xe6, 'l', 0x00,
		0x66, 0xc7, 0x45, 0xe8, 'o', 0x00,
		0x66, 0xc7, 0x45, 0xea, 0x00, 0x00,
		0x48, 0x83, 0xec, 0x20,
		0xc7, 0x04, 0x24, 'a', 'b', 'c', 'd',
		0xc7, 0x44, 0x24, 0x04, 'e', 'f', 'g', 'h',
		0x48, 0x83, 0xc4, 0x20,
		0xc3
	};
	memcpy(img + 0x100, fcn2_code, sizeof(fcn2_code));

	mu_assert_true(rz_io_write_at(core->io, SS_IMG_BASE, img, sizeof(img)), "write x64 image");

	RzAnalysisFunction *f1 = rz_analysis_create_function(core->analysis, "fcn_ascii", SS_IMG_BASE + 0x00, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *f2 = rz_analysis_create_function(core->analysis, "fcn_wide", SS_IMG_BASE + 0x100, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(f1, "f1");
	mu_assert_notnull(f2, "f2");
	rz_analysis_fcn(core->analysis, f1, f1->addr, sizeof(fcn1_code), RZ_ANALYSIS_XREF_TYPE_NULL);
	rz_analysis_fcn(core->analysis, f2, f2->addr, sizeof(fcn2_code), RZ_ANALYSIS_XREF_TYPE_NULL);

	RzPVector /*<RzCoreStackString *>*/ *all = rz_core_analysis_stack_strings(core, NULL);
	mu_assert_notnull(all, "all stack strings");
	mu_assert_true(stack_strings_contains(all, "kernel32.dll", true, RZ_STRING_ENC_8BIT),
		"recover movabs + dword + xor-nul kernel32.dll");
	mu_assert_true(stack_strings_contains(all, "trapode", true, RZ_STRING_ENC_8BIT),
		"recover xor-deobfuscated constant register string");
	mu_assert_true(stack_strings_contains(all, "hello", true, RZ_STRING_ENC_UTF16LE),
		"recover UTF-16LE wide stack string");
	mu_assert_true(stack_strings_contains(all, "abcdefgh", false, RZ_STRING_ENC_8BIT),
		"recover SP-relative stack string");
	rz_pvector_free(all);

	// Exercise single-function API and all print modes (JSON, TABLE, QUIET, QUIETEST)
	RzCmdStateOutput state;
	rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_JSON, core);
	mu_assert_true(rz_core_analysis_stack_strings_print(core, f1, &state), "print json");
	const char *jout = pj_string(state.d.pj);
	mu_assert_notnull(strstr(jout, "\"kernel32.dll\""), "json contains kernel32.dll");
	rz_cmd_state_output_fini(&state);

	rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_TABLE, core);
	mu_assert_true(rz_core_analysis_stack_strings_print(core, f1, &state), "print table");
	rz_cmd_state_output_fini(&state);

	rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_QUIET, core);
	mu_assert_true(rz_core_analysis_stack_strings_print(core, f1, &state), "print quiet");
	rz_cmd_state_output_fini(&state);

	rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_QUIETEST, core);
	mu_assert_true(rz_core_analysis_stack_strings_print(core, f1, &state), "print quietest");
	rz_cmd_state_output_fini(&state);

	rz_core_stack_string_free(NULL);
	rz_core_free(core);
	mu_end;
}

bool test_stack_strings_x86_32_push(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x200", RZ_PERM_RWX, SS_IMG_BASE);
	mu_assert_notnull(cf, "open malloc://0x200");
	rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, SS_IMG_BASE, 0x200);
	rz_config_set_string(core->config, "asm.arch", "x86");
	rz_config_set_integer(core->config, "asm.bits", 32);

	// push 0x00657865 ("exe\0")
	// mov eax, 0x2e646d63 ("cmd.")
	// push eax
	// call 0x1040 (flushes stack before clobber)
	// pop eax
	// pop eax
	// ret
	ut8 img[0x200];
	memset(img, 0x90, sizeof(img));
	const ut8 code[] = {
		0x68, 'e', 'x', 'e', 0x00,
		0xb8, 'c', 'm', 'd', '.',
		0x50,
		0xe8, 0x30, 0x00, 0x00, 0x00,
		0x58,
		0x58,
		0xc3
	};
	memcpy(img, code, sizeof(code));
	img[0x40] = 0xc3;
	mu_assert_true(rz_io_write_at(core->io, SS_IMG_BASE, img, sizeof(img)), "write x32 image");

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "fcn_push", SS_IMG_BASE, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "fcn");
	rz_analysis_fcn(core->analysis, fcn, fcn->addr, sizeof(code), RZ_ANALYSIS_XREF_TYPE_NULL);

	RzPVector /*<RzCoreStackString *>*/ *items = rz_core_analysis_stack_strings(core, fcn);
	mu_assert_notnull(items, "items");
	mu_assert_true(stack_strings_contains(items, "cmd.exe", false, RZ_STRING_ENC_8BIT),
		"recover x86-32 push imm + push reg cmd.exe");
	rz_pvector_free(items);

	rz_core_free(core);
	mu_end;
}

bool test_stack_strings_simd_and_inplace_xor(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x300", RZ_PERM_RWX, SS_IMG_BASE);
	mu_assert_notnull(cf, "open malloc://0x300");
	rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, SS_IMG_BASE, 0x300);
	rz_config_set_string(core->config, "asm.arch", "x86");
	rz_config_set_integer(core->config, "asm.bits", 64);

	ut8 img[0x300];
	memset(img, 0x90, sizeof(img));

	// 16-byte XOR-encrypted constant at 0x1100 and 16-byte key at 0x1110
	const char *plain16 = "hxxp://test.bin";
	const ut8 xor_key = 0x5a;
	for (size_t i = 0; i < 16; i++) {
		img[0x100 + i] = (ut8)plain16[i] ^ xor_key;
		img[0x110 + i] = xor_key;
	}

	// 0x1000:
	// 0x1000: movaps xmm0, xmmword [rip + 0xf9]   (0f 28 05 f9 00 00 00) -> 0x1100
	// 0x1007: pxor   xmm0, xmmword [rip + 0x101]  (66 0f ef 05 01 01 00 00) -> 0x1110
	// 0x100f: movups xmmword [rbp - 0x20], xmm0   (0f 11 45 e0)
	// In-place stack XOR of "flag" ^ 0x33 at [rbp - 0x30]:
	// 0x1013: mov dword [rbp - 0x30], 'flag'^0x33 (c7 45 d0 ...)
	// 0x101a: xor dword [rbp - 0x30], 0x33333333  (81 75 d0 33 33 33 33)
	// 0x1021: mov byte  [rbp - 0x2c], 0           (c6 45 d4 00)
	// Push/pop wide string "PUSH" (UTF-16LE) at [rbp - 0x50]:
	// push 'P'; pop rax; mov word [rbp - 0x50], ax (6a 50 58 66 89 45 b0)
	// push 'U'; pop rax; mov word [rbp - 0x4e], ax (6a 55 58 66 89 45 b2)
	// push 'S'; pop rax; mov word [rbp - 0x4c], ax (6a 53 58 66 89 45 b4)
	// push 'H'; pop rax; mov word [rbp - 0x4a], ax (6a 48 58 66 89 45 b6)
	// push 0;   pop rax; mov word [rbp - 0x48], ax (6a 00 58 66 89 45 b8)
	// ret                                         (c3)
	const ut8 code[] = {
		0x0f, 0x28, 0x05, 0xf9, 0x00, 0x00, 0x00,
		0x66, 0x0f, 0xef, 0x05, 0x01, 0x01, 0x00, 0x00,
		0x0f, 0x11, 0x45, 0xe0,
		0xc7, 0x45, 0xd0, 'f' ^ 0x33, 'l' ^ 0x33, 'a' ^ 0x33, 'g' ^ 0x33,
		0x81, 0x75, 0xd0, 0x33, 0x33, 0x33, 0x33,
		0xc6, 0x45, 0xd4, 0x00,
		0x6a, 'P', 0x58, 0x66, 0x89, 0x45, 0xb0,
		0x6a, 'U', 0x58, 0x66, 0x89, 0x45, 0xb2,
		0x6a, 'S', 0x58, 0x66, 0x89, 0x45, 0xb4,
		0x6a, 'H', 0x58, 0x66, 0x89, 0x45, 0xb6,
		0x6a, 0x00, 0x58, 0x66, 0x89, 0x45, 0xb8,
		0xc3
	};
	memcpy(img, code, sizeof(code));
	mu_assert_true(rz_io_write_at(core->io, SS_IMG_BASE, img, sizeof(img)), "write simd img");

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "fcn_simd", SS_IMG_BASE, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "fcn_simd");
	rz_analysis_fcn(core->analysis, fcn, fcn->addr, sizeof(code), RZ_ANALYSIS_XREF_TYPE_NULL);

	RzPVector /*<RzCoreStackString *>*/ *items = rz_core_analysis_stack_strings(core, fcn);
	mu_assert_notnull(items, "simd items");
	mu_assert_true(stack_strings_contains(items, "hxxp://test.bin", true, RZ_STRING_ENC_8BIT),
		"recover 16-byte SIMD movaps+pxor+movups stack string");
	mu_assert_true(stack_strings_contains(items, "flag", true, RZ_STRING_ENC_8BIT),
		"recover in-place stack dword XOR string");
	mu_assert_true(stack_strings_contains(items, "PUSH", true, RZ_STRING_ENC_UTF16LE),
		"recover push+pop UTF-16LE stack string");
	rz_pvector_free(items);

	rz_core_free(core);
	mu_end;
}

bool test_stack_strings_arm64_three_op(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x100", RZ_PERM_RWX, SS_IMG_BASE);
	mu_assert_notnull(cf, "open malloc://0x100");
	rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, SS_IMG_BASE, 0x100);
	rz_config_set_string(core->config, "asm.arch", "arm");
	rz_config_set_integer(core->config, "asm.bits", 64);

	// ARM64 3-operand ADD/SUB/EOR stack-string builder:
	// sub  sp, sp, #0x20         (d10083ff)
	// movz w0, #0x6261           (528c4c20) -> "ab"
	// strh w0, [sp, #0x0]        (790003e0)
	// add  w1, w0, #0x202        (11080801) -> "cd"
	// strh w1, [sp, #0x2]        (790007e1)
	// movz w2, #0x6867           (528d0ce2) -> "gh"
	// sub  w3, w2, #0x202        (51080843) -> "ef"
	// strh w3, [sp, #0x4]        (79000be3)
	// strh w2, [sp, #0x6]        (79000fe2)
	// eor  w4, w2, w2            (4a020044) -> 0
	// strb w4, [sp, #0x8]        (390023e4)
	// add  sp, sp, #0x20         (910083ff)
	// ret                        (d65f03c0)
	const ut8 code[] = {
		0xff, 0x83, 0x00, 0xd1,
		0x20, 0x4c, 0x8c, 0x52,
		0xe0, 0x03, 0x00, 0x79,
		0x01, 0x08, 0x08, 0x11,
		0xe1, 0x07, 0x00, 0x79,
		0xe2, 0x0c, 0x8d, 0x52,
		0x43, 0x08, 0x08, 0x51,
		0xe3, 0x0b, 0x00, 0x79,
		0xe2, 0x0f, 0x00, 0x79,
		0x44, 0x00, 0x02, 0x4a,
		0xe4, 0x23, 0x00, 0x39,
		0xff, 0x83, 0x00, 0x91,
		0xc0, 0x03, 0x5f, 0xd6
	};
	mu_assert_true(rz_io_write_at(core->io, SS_IMG_BASE, code, sizeof(code)), "write arm64 code");

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "fcn_arm64", SS_IMG_BASE, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "fcn_arm64");
	rz_analysis_fcn(core->analysis, fcn, fcn->addr, sizeof(code), RZ_ANALYSIS_XREF_TYPE_NULL);

	RzPVector /*<RzCoreStackString *>*/ *items = rz_core_analysis_stack_strings(core, fcn);
	mu_assert_notnull(items, "arm64 items");
	mu_assert_true(stack_strings_contains(items, "abcdefgh", false, RZ_STRING_ENC_8BIT),
		"recover ARM64 3-operand ADD/SUB/EOR SP-relative stack string");
	mu_assert_eq(rz_pvector_len(items), 1, "single deduplicated ARM64 string");
	const RzCoreStackString *ss = rz_pvector_at(items, 0);
	mu_assert_eq(ss->stack_off, -0x20, "ARM64 3-operand sub sp, sp, #0x20 tracked sp_delta");
	rz_pvector_free(items);

	rz_core_free(core);
	mu_end;
}

#undef SS_IMG_BASE
#undef SS_IMG_SIZE

#define PDF_DISCONT_BASE 0x1000
#define PDF_DISCONT_SIZE 0x4000

bool test_pdfj_discontinuous_and_bb_middle_restore(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x4000", RZ_PERM_RWX, PDF_DISCONT_BASE);
	mu_assert_notnull(cf, "open malloc://0x4000");
	rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, PDF_DISCONT_BASE, PDF_DISCONT_SIZE);
	rz_config_set_string(core->config, "asm.arch", "x86");
	rz_config_set_integer(core->config, "asm.bits", 64);
	rz_config_set_bool(core->config, "asm.bb.middle", true);

	ut8 img[PDF_DISCONT_SIZE];
	memset(img, 0x90, sizeof(img));
	// Hot block at 0x1000: jmp 0x3800 (gap = 0x27fb > 4096)
	img[0x00] = 0xe9;
	rz_write_at_le32(img, 0x27fb, 0x01);
	// Cold block 1 at 0x3800: test eax, eax; je 0x3805; nop
	img[0x2800] = 0x85;
	img[0x2801] = 0xc0;
	img[0x2802] = 0x74;
	img[0x2803] = 0x01;
	img[0x2804] = 0x90;
	// Cold block 2 at 0x3805 (contiguous with 0x3800): xor eax, eax; ret
	img[0x2805] = 0x31;
	img[0x2806] = 0xc0;
	img[0x2807] = 0xc3;
	mu_assert_true(rz_io_write_at(core->io, PDF_DISCONT_BASE, img, sizeof(img)), "write split fcn");

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "split_fcn", PDF_DISCONT_BASE, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "fcn");
	rz_analysis_fcn(core->analysis, fcn, fcn->addr, 0x10, RZ_ANALYSIS_XREF_TYPE_NULL);
	// Add a zero-size block to exercise empty-BB skip guards in both pdf and pdfj
	RzAnalysisBlock *empty_bb = rz_analysis_create_block(core->analysis, PDF_DISCONT_BASE + 0x2900, 0);
	mu_assert_notnull(empty_bb, "empty_bb");
	rz_analysis_function_add_block(fcn, empty_bb);
	rz_analysis_block_unref(empty_bb);

	rz_config_set_integer(core->config, "scr.color", 0);
	char *pdf_out = rz_core_cmd_str(core, "pdf @ 0x1000");
	mu_assert_notnull(pdf_out, "pdf succeeds on split fcn");
	mu_assert_notnull(strstr(pdf_out, "discontinuous chunk 0x3800"), "pdf prints discontinuous chunk separator");
	mu_assert_notnull(strstr(pdf_out, "ret"), "pdf prints coalesced cold chunk ret");
	free(pdf_out);

	PJ *pj = pj_new();
	mu_assert_notnull(pj, "pj");
	mu_assert_true(rz_core_print_function_disasm_json(core, fcn, pj), "pdfj succeeds on split fcn");
	const char *json = pj_string(pj);
	mu_assert_notnull(strstr(json, "\"split_fcn\""), "json has function name");
	mu_assert_notnull(strstr(json, "\"ret\""), "json has cold block ret");
	mu_assert_true(rz_config_get_bool(core->config, "asm.bb.middle"), "asm.bb.middle restored to true");
	pj_free(pj);

	rz_core_free(core);
	mu_end;
}

#undef PDF_DISCONT_BASE
#undef PDF_DISCONT_SIZE

#define SI_IMG_BASE 0x1000
#define SI_IMG_SIZE 0x200

bool test_struct_infer_and_interproc_tp(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x200", RZ_PERM_RWX, SI_IMG_BASE);
	mu_assert_notnull(cf, "open malloc://0x200");
	rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, SI_IMG_BASE, SI_IMG_SIZE);
	rz_config_set_string(core->config, "asm.arch", "x86");
	rz_config_set_integer(core->config, "asm.bits", 64);

	ut8 img[SI_IMG_SIZE];
	memset(img, 0x90, sizeof(img));

	// caller at 0x1000:
	// 0x1000: mov qword [rdi + 0x08], rax    (48 89 47 08)  [out-of-order offset before 0x00]
	// 0x1004: mov eax, dword [rdi]           (8b 07)
	// 0x1006: mov rbx, rdi                   (48 89 fb)
	// 0x1009: mov byte [rbx + 0x10], 1       (c6 43 10 01)
	// 0x100d: mov dword [rbx + 0x10], eax    (89 43 10)     [widen + repeat write at 0x10]
	// 0x1010: mov eax, dword [rbx + 0x10]    (8b 43 10)     [repeat read at 0x10]
	// 0x1013: add rbx, 0x14                  (48 83 c3 14)  [ADD alias tracking]
	// 0x1017: lea rdx, [rbx + 0x00]          (48 8d 13)
	// 0x101a: mov word [rdx + 0x02], ax      (66 89 42 02)  [offset 0x16]
	// 0x101e: call 0x1080                    (e8 5d 00 00 00)
	// 0x1023: ret                            (c3)
	const ut8 caller_code[] = {
		0x48, 0x89, 0x47, 0x08,
		0x8b, 0x07,
		0x48, 0x89, 0xfb,
		0xc6, 0x43, 0x10, 0x01,
		0x89, 0x43, 0x10,
		0x8b, 0x43, 0x10,
		0x48, 0x83, 0xc3, 0x14,
		0x48, 0x8d, 0x13,
		0x66, 0x89, 0x42, 0x02,
		0xe8, 0x5d, 0x00, 0x00, 0x00,
		0xc3
	};
	memcpy(img + 0x00, caller_code, sizeof(caller_code));

	// helper at 0x1080:
	// 0x1080: mov rax, qword [rdi + 0x20]    (48 8b 47 20)
	// 0x1084: ret                            (c3)
	const ut8 helper_code[] = {
		0x48, 0x8b, 0x47, 0x20,
		0xc3
	};
	memcpy(img + 0x80, helper_code, sizeof(helper_code));

	mu_assert_true(rz_io_write_at(core->io, SI_IMG_BASE, img, sizeof(img)), "write image");

	RzAnalysisFunction *f_caller = rz_analysis_create_function(core->analysis, "caller", SI_IMG_BASE + 0x00, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *f_helper = rz_analysis_create_function(core->analysis, "helper", SI_IMG_BASE + 0x80, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(f_caller, "f_caller");
	mu_assert_notnull(f_helper, "f_helper");
	rz_analysis_fcn(core->analysis, f_caller, f_caller->addr, sizeof(caller_code), RZ_ANALYSIS_XREF_TYPE_NULL);
	rz_analysis_fcn(core->analysis, f_helper, f_helper->addr, sizeof(helper_code), RZ_ANALYSIS_XREF_TYPE_NULL);

	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	RzAnalysisVarStorage stor_rdi = {
		.type = RZ_ANALYSIS_VAR_STORAGE_REG,
		.reg = "rdi",
	};
	RzType *t0 = rz_type_identifier_of_base_type_str(typedb, "int64_t");
	RzType *t1 = rz_type_identifier_of_base_type_str(typedb, "int64_t");
	RzAnalysisVar *v_caller = rz_analysis_function_set_var(f_caller, &stor_rdi, t0, 8, "arg1");
	RzAnalysisVar *v_helper = rz_analysis_function_set_var(f_helper, &stor_rdi, t1, 8, "arg1");
	rz_type_free(t0);
	rz_type_free(t1);
	mu_assert_notnull(v_caller, "v_caller");
	mu_assert_notnull(v_helper, "v_helper");

	RzCoreInferredStruct *st = rz_core_analysis_infer_struct(core, f_caller, "rdi", "MyCtx", true);
	mu_assert_notnull(st, "inferred struct");
	mu_assert_true(st->saved, "saved in typedb");
	mu_assert_eq(st->total_size, 0x28, "total struct size 0x28");
	mu_assert_eq(rz_pvector_len(st->fields), 5, "5 distinct fields across caller+helper");

	const ut64 exp_offs[] = { 0x00, 0x08, 0x10, 0x16, 0x20 };
	const ut32 exp_szs[] = { 4, 8, 4, 2, 8 };
	for (size_t i = 0; i < RZ_ARRAY_SIZE(exp_offs); i++) {
		const RzCoreInferredField *fld = rz_pvector_at(st->fields, i);
		mu_assert_eq(fld->offset, exp_offs[i], "field offset");
		mu_assert_eq(fld->size, exp_szs[i], "field size");
	}
	rz_core_inferred_struct_free(st);

	const RzBaseType *bt = rz_type_db_get_struct(typedb, "MyCtx");
	mu_assert_notnull(bt, "MyCtx registered in RzTypeDB");
	mu_assert_eq(rz_vector_len(&bt->struct_data.members), 5, "5 struct members in RzTypeDB");

	char *t_caller = rz_type_as_string(typedb, v_caller->type);
	char *t_helper = rz_type_as_string(typedb, v_helper->type);
	mu_assert_notnull(t_caller, "caller var type string");
	mu_assert_notnull(t_helper, "helper var type string");
	mu_assert_notnull(strstr(t_caller, "MyCtx"), "caller arg1 typed as MyCtx *");
	mu_assert_notnull(strstr(t_helper, "MyCtx"), "helper arg1 inter-procedurally typed as MyCtx *");
	free(t_caller);
	free(t_helper);

	// Print modes (STANDARD, TABLE, JSON) and unknown register guard
	RzCmdStateOutput state;
	rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_JSON, core);
	mu_assert_true(rz_core_analysis_infer_struct_print(core, f_caller, "rdi", NULL, false, &state), "print json");
	mu_assert_notnull(strstr(pj_string(state.d.pj), "\"field_0x20\""), "json has callee field");
	rz_cmd_state_output_fini(&state);

	rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_TABLE, core);
	mu_assert_true(rz_core_analysis_infer_struct_print(core, f_caller, "rdi", "MyCtx", false, &state), "print table");
	rz_cmd_state_output_fini(&state);

	rz_cmd_state_output_init(&state, RZ_OUTPUT_MODE_STANDARD, core);
	mu_assert_true(rz_core_analysis_infer_struct_print(core, f_caller, "rdi", "MyCtx", false, &state), "print standard");
	rz_cmd_state_output_fini(&state);

	mu_assert_null(rz_core_analysis_infer_struct(core, f_caller, "no_such_reg", NULL, false), "invalid reg returns NULL");
	rz_core_inferred_field_free(NULL);
	rz_core_inferred_struct_free(NULL);

	rz_core_free(core);
	mu_end;
}

bool test_struct_infer_call_clobber_and_overflow(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x100", RZ_PERM_RWX, SI_IMG_BASE);
	mu_assert_notnull(cf, "open malloc://0x100");
	rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, SI_IMG_BASE, 0x100);
	rz_config_set_string(core->config, "asm.arch", "x86");
	rz_config_set_integer(core->config, "asm.bits", 64);

	// 0x00: mov eax, dword [rdi]           (8b 07)               -> +0x00 (4B)
	// 0x02: mov rbx, rdi                   (48 89 fb)            -> callee-saved alias
	// 0x05: mov rax, rdi                   (48 89 f8)            -> volatile alias
	// 0x08: call rax                       (ff d0)               -> UCALL clears volatile rdi/rax, keeps rbx
	// 0x0a: mov ecx, dword [rdi + 0x40]    (8b 4f 40)            -> ignored (volatile clobbered)
	// 0x0d: mov edx, dword [rax + 0x48]    (8b 50 48)            -> ignored (volatile clobbered)
	// 0x10: mov rcx, qword [rbx + 0x18]    (48 8b 4b 18)         -> +0x18 (8B, callee-saved preserved)
	// 0x14: mov eax, dword [rbx - 0x20]    (8b 43 e0)            -> ignored (negative offset)
	// 0x17: add rbx, -0x80000000           (48 81 c3 00 00 00 80)-> out-of-range imm clears rbx alias
	// 0x1e: mov eax, dword [rbx + 0x04]    (8b 43 04)            -> ignored (alias cleared)
	// 0x21: ret                            (c3)
	const ut8 code[] = {
		0x8b, 0x07,
		0x48, 0x89, 0xfb,
		0x48, 0x89, 0xf8,
		0xff, 0xd0,
		0x8b, 0x4f, 0x40,
		0x8b, 0x50, 0x48,
		0x48, 0x8b, 0x4b, 0x18,
		0x8b, 0x43, 0xe0,
		0x48, 0x81, 0xc3, 0x00, 0x00, 0x00, 0x80,
		0x8b, 0x43, 0x04,
		0xc3
	};
	mu_assert_true(rz_io_write_at(core->io, SI_IMG_BASE, code, sizeof(code)), "write code");

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "call_clobber", SI_IMG_BASE, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "fcn");
	rz_analysis_fcn(core->analysis, fcn, fcn->addr, sizeof(code), RZ_ANALYSIS_XREF_TYPE_NULL);

	RzCoreInferredStruct *st = rz_core_analysis_infer_struct(core, fcn, "rdi", "ClobberCtx", false);
	mu_assert_notnull(st, "inferred struct");
	mu_assert_eq(rz_pvector_len(st->fields), 2, "only pre-call +0x0 and callee-saved +0x18 inferred");
	const RzCoreInferredField *f0 = rz_pvector_at(st->fields, 0);
	const RzCoreInferredField *f1 = rz_pvector_at(st->fields, 1);
	mu_assert_eq(f0->offset, 0x00, "field 0 at 0x00");
	mu_assert_eq(f0->size, 4, "field 0 size 4");
	mu_assert_eq(f1->offset, 0x18, "field 1 at 0x18");
	mu_assert_eq(f1->size, 8, "field 1 size 8");
	mu_assert_eq(st->total_size, 0x20, "total size 0x20");
	rz_core_inferred_struct_free(st);

	rz_core_free(core);
	mu_end;
}

#undef SI_IMG_BASE
#undef SI_IMG_SIZE

static bool is_valid_utf8_str(const char *s) {
	const ut8 *p = (const ut8 *)s;
	size_t remaining = strlen(s);
	while (remaining > 0) {
		RzCodePoint cp = 0;
		size_t step = rz_utf8_decode(p, remaining, &cp, false);
		if (step == 0 || step > remaining) {
			return false;
		}
		p += step;
		remaining -= step;
	}
	return true;
}

#define DISASM_STR_BASE 0x1000
#define DISASM_STR_SIZE 0x400

bool test_disasm_str_comment_clamp_and_utf8_truncation(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://0x400", RZ_PERM_RWX, DISASM_STR_BASE);
	mu_assert_notnull(cf, "open malloc://0x400");
	rz_io_map_add(core->io, cf->fd, RZ_PERM_RWX, 0, DISASM_STR_BASE, DISASM_STR_SIZE);
	rz_config_set_string(core->config, "asm.arch", "x86");
	rz_config_set_integer(core->config, "asm.bits", 64);
	rz_config_set_integer(core->config, "scr.color", 0);

	ut8 img[DISASM_STR_SIZE];
	memset(img, 0x90, sizeof(img));

	// 1) Non-NUL-terminated UTF-16LE string "HELLO=" (12 bytes) at 0x1100 followed immediately
	//    by non-NUL UTF-16LE garbage (0x00, 0x80 = U+8000, 'X', 0x00) as in .NET #US heaps.
	//    0x1000: lea rax, [rip + 0xf9] (48 8d 05 f9 00 00 00) -> 0x1100
	const ut8 insn1[] = { 0x48, 0x8d, 0x05, 0xf9, 0x00, 0x00, 0x00 };
	memcpy(img + 0x00, insn1, sizeof(insn1));
	const ut8 utf16_non_nul[] = {
		'H', 0, 'E', 0, 'L', 0, 'L', 0, 'O', 0, '=', 0,
		0x00, 0x80, 'X', 0x00, 'Y', 0x00, 0x00, 0x00
	};
	memcpy(img + 0x100, utf16_non_nul, sizeof(utf16_non_nul));

	// 2) Long UTF-8 string (>128 bytes) with 3-byte UTF-8 runes straddling byte 128 at 0x1200.
	//    0x1010: lea rbx, [rip + 0x1e9] (48 8d 1d e9 01 00 00) -> 0x1200
	const ut8 insn2[] = { 0x48, 0x8d, 0x1d, 0xe9, 0x01, 0x00, 0x00 };
	memcpy(img + 0x10, insn2, sizeof(insn2));
	memset(img + 0x200, 'A', 127);
	// 3-byte UTF-8 U+4E2D (0xe4 0xb8 0xad) starting at offset 127 (straddles 128)
	img[0x200 + 127] = 0xe4;
	img[0x200 + 128] = 0xb8;
	img[0x200 + 129] = 0xad;
	img[0x200 + 130] = 'Z';
	img[0x200 + 131] = 0x00;

	// 3) Concatenated non-NUL-terminated UTF-8 strings ("TEST" + "QW") with adjacent meta entries at 0x1300/0x1304
	//    0x1020: lea rcx, [rip + 0x2d9] (48 8d 0d d9 02 00 00) -> 0x1300
	const ut8 insn3[] = { 0x48, 0x8d, 0x0d, 0xd9, 0x02, 0x00, 0x00 };
	memcpy(img + 0x20, insn3, sizeof(insn3));
	const ut8 concat_utf8[] = { 'T', 'E', 'S', 'T', 'Q', 'W', 0 };
	memcpy(img + 0x300, concat_utf8, sizeof(concat_utf8));

	// 4) Scanner-shortened NUL-terminated C string with control byte ("Ctrl:\x0bEnd\0") at 0x1340
	//    0x1030: lea rdx, [rip + 0x309] (48 8d 15 09 03 00 00) -> 0x1340
	const ut8 insn4[] = { 0x48, 0x8d, 0x15, 0x09, 0x03, 0x00, 0x00 };
	memcpy(img + 0x30, insn4, sizeof(insn4));
	const ut8 ctrl_cstr[] = { 'C', 't', 'r', 'l', ':', '\v', 'E', 'n', 'd', 0 };
	memcpy(img + 0x340, ctrl_cstr, sizeof(ctrl_cstr));

	// 5) Non-NUL UTF-16LE string ("PROBE1") followed by trailing byte > 1 and adjacent meta at +2 bytes
	//    0x1040: lea rsi, [rip + 0x319] (48 8d 35 19 03 00 00) -> 0x1360
	const ut8 insn5[] = { 0x48, 0x8d, 0x35, 0x19, 0x03, 0x00, 0x00 };
	memcpy(img + 0x40, insn5, sizeof(insn5));
	const ut8 utf16_probe_hit[] = {
		'P', 0, 'R', 0, 'O', 0, 'B', 0, 'E', 0, '1', 0,
		0x05, 0x00,
		'N', 0, 'E', 0, 'X', 0, 'T', 0, 0, 0
	};
	memcpy(img + 0x360, utf16_probe_hit, sizeof(utf16_probe_hit));

	// 6) Non-NUL UTF-16LE string ("KEEP") followed by U+0001 ({0x01, 0x00}) + "Z" with no adjacent meta
	//    0x1050: lea rdi, [rip + 0x339] (48 8d 3d 39 03 00 00) -> 0x1390
	const ut8 insn6[] = { 0x48, 0x8d, 0x3d, 0x39, 0x03, 0x00, 0x00 };
	memcpy(img + 0x50, insn6, sizeof(insn6));
	const ut8 utf16_probe_miss[] = {
		'K', 0, 'E', 0, 'E', 0, 'P', 0,
		0x01, 0x00, 'Z', 0x00, 0x00, 0x00
	};
	memcpy(img + 0x390, utf16_probe_miss, sizeof(utf16_probe_miss));

	// 8) Isolated non-NUL UTF-8 string ("Unknown") followed by unreferenced printable text ("invalid")
	//    0x1060: lea rax, [rip + 0x359] (48 8d 05 59 03 00 00) -> 0x13c0
	const ut8 insn8[] = { 0x48, 0x8d, 0x05, 0x59, 0x03, 0x00, 0x00 };
	memcpy(img + 0x60, insn8, sizeof(insn8));
	const ut8 isolated_go[] = "Unknowninvalid";
	memcpy(img + 0x3c0, isolated_go, sizeof(isolated_go));

	mu_assert_true(rz_io_write_at(core->io, DISASM_STR_BASE, img, sizeof(img)), "write test img");

	rz_meta_set_with_subtype(core->analysis, RZ_META_TYPE_STRING, RZ_STRING_ENC_UTF16LE,
		DISASM_STR_BASE + 0x100, 12, "HELLO=");
	rz_flag_set(core->flags, "str.HELLO", DISASM_STR_BASE + 0x100, 12);
	rz_flag_set(core->flags, "str.LONGUTF8", DISASM_STR_BASE + 0x200, 132);
	rz_meta_set_with_subtype(core->analysis, RZ_META_TYPE_STRING, RZ_STRING_ENC_UTF8,
		DISASM_STR_BASE + 0x300, 4, "TEST");
	rz_meta_set_with_subtype(core->analysis, RZ_META_TYPE_STRING, RZ_STRING_ENC_UTF8,
		DISASM_STR_BASE + 0x304, 2, "QW");
	rz_meta_set_with_subtype(core->analysis, RZ_META_TYPE_STRING, RZ_STRING_ENC_8BIT,
		DISASM_STR_BASE + 0x340, 5, "Ctrl:");
	rz_meta_set_with_subtype(core->analysis, RZ_META_TYPE_STRING, RZ_STRING_ENC_8BIT,
		DISASM_STR_BASE + 0x345, 4, "\vEnd");
	rz_flag_set(core->flags, "str.Ctrl", DISASM_STR_BASE + 0x340, 5);
	rz_meta_set_with_subtype(core->analysis, RZ_META_TYPE_STRING, RZ_STRING_ENC_UTF16LE,
		DISASM_STR_BASE + 0x360, 12, "PROBE1");
	rz_meta_set_with_subtype(core->analysis, RZ_META_TYPE_STRING, RZ_STRING_ENC_UTF16LE,
		DISASM_STR_BASE + 0x360 + 14, 8, "NEXT");
	rz_meta_set_with_subtype(core->analysis, RZ_META_TYPE_STRING, RZ_STRING_ENC_UTF16LE,
		DISASM_STR_BASE + 0x390, 8, "KEEP");
	rz_meta_set_with_subtype(core->analysis, RZ_META_TYPE_STRING, RZ_STRING_ENC_UTF8,
		DISASM_STR_BASE + 0x3c0, 7, "Unknown");
	rz_flag_set(core->flags, "str.Unknown", DISASM_STR_BASE + 0x3c0, 7);

	char *out1 = rz_core_cmd_str(core, "pd 1 @ 0x1000");
	mu_assert_notnull(out1, "pd 1 @ 0x1000");
	mu_assert_notnull(strstr(out1, "u\"HELLO=\""), "meta-clamped UTF-16LE stops at exact 12-byte boundary");
	mu_assert_null(strstr(out1, "XY"), "meta-clamped UTF-16LE does not overrun into trailing bytes");
	free(out1);

	char *out2 = rz_core_cmd_str(core, "pd 1 @ 0x1010");
	mu_assert_notnull(out2, "pd 1 @ 0x1010");
	mu_assert_true(is_valid_utf8_str(out2), "128-byte truncated string comment remains valid UTF-8");
	mu_assert_null(strstr(out2, "Z"), "long string truncated before trailing Z");
	free(out2);

	char *out3 = rz_core_cmd_str(core, "pd 1 @ 0x1020");
	mu_assert_notnull(out3, "pd 1 @ 0x1020");
	mu_assert_notnull(strstr(out3, "\"TEST\""), "adjacent-meta UTF-8 stops at 4-byte boundary");
	mu_assert_null(strstr(out3, "QW"), "adjacent-meta UTF-8 does not overrun into next string");
	free(out3);

	char *out4 = rz_core_cmd_str(core, "pd 1 @ 0x1030");
	mu_assert_notnull(out4, "pd 1 @ 0x1030");
	mu_assert_notnull(strstr(out4, "Ctrl:\\vEnd"), "NUL-terminated C string with control byte is not prematurely clamped");
	free(out4);

	char *out5 = rz_core_cmd_str(core, "pd 1 @ 0x1040");
	mu_assert_notnull(out5, "pd 1 @ 0x1040");
	mu_assert_notnull(strstr(out5, "u\"PROBE1\""), "wide-string probe clamps at adjacent metadata within 5 bytes");
	mu_assert_null(strstr(out5, "NEXT"), "wide-string probe does not overrun into next string");
	free(out5);

	char *out6 = rz_core_cmd_str(core, "pd 1 @ 0x1050");
	mu_assert_notnull(out6, "pd 1 @ 0x1050");
	mu_assert_notnull(strstr(out6, "KEEP"), "wide-string without adjacent metadata preserves string");
	mu_assert_notnull(strstr(out6, "Z"), "U+0001 ({0x01, 0x00}) without adjacent meta is not prematurely clamped");
	free(out6);

	// 7) Explicit str.encoding mismatch against meta_enc skips clamping
	rz_config_set_string(core->config, "str.encoding", "utf8");
	char *out7 = rz_core_cmd_str(core, "pd 1 @ 0x1000");
	mu_assert_notnull(out7, "pd 1 @ 0x1000 with str.encoding=utf8");
	mu_assert_null(strstr(out7, "u\"HELLO=\""), "explicit utf8 str.encoding does not clamp as UTF-16LE");
	free(out7);
	rz_config_set_string(core->config, "str.encoding", "guess");

	// 8) Isolated non-NUL UTF-8 string without adjacent meta: preserved for C, clamped for Go/Rust
	char *out8_c = rz_core_cmd_str(core, "pd 1 @ 0x1060");
	mu_assert_notnull(out8_c, "pd 1 @ 0x1060 default lang");
	mu_assert_notnull(strstr(out8_c, "\"Unknowninvalid\""), "default lang does not clamp isolated non-NUL UTF-8");
	free(out8_c);

	rz_config_set_string(core->config, "bin.lang", "go");
	char *out8_go = rz_core_cmd_str(core, "pd 1 @ 0x1060");
	mu_assert_notnull(out8_go, "pd 1 @ 0x1060 bin.lang=go");
	mu_assert_notnull(strstr(out8_go, "\"Unknown\""), "bin.lang=go clamps isolated Go string to meta size");
	mu_assert_null(strstr(out8_go, "invalid"), "bin.lang=go does not overrun into trailing .rodata");
	free(out8_go);
	rz_config_set_string(core->config, "bin.lang", "");

	rz_core_free(core);
	mu_end;
}

#undef DISASM_STR_BASE
#undef DISASM_STR_SIZE

static bool test_com_guid_lookup_and_scan(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core should be created");

	char *name = rz_core_com_guid_lookup(core, "00021401-0000-0000-c000-000000000046");
	mu_assert_streq_free(name, "CLSID_ShellLink", "lowercase lookup");

	name = rz_core_com_guid_lookup(core, "{00021401-0000-0000-C000-000000000046}");
	mu_assert_streq_free(name, "CLSID_ShellLink", "braced uppercase lookup");

	name = rz_core_com_guid_lookup(core, "00000000-0000-0000-c000-000000000046");
	mu_assert_streq_free(name, "IID_IUnknown", "IID_IUnknown lookup");

	mu_assert_null(rz_core_com_guid_lookup(core, "deadbeef-dead-beef-dead-beefdeadbeef"), "unknown guid");
	mu_assert_null(rz_core_com_guid_lookup(core, "not-a-guid"), "malformed guid");
	mu_assert_null(rz_core_com_guid_lookup(core, ""), "empty guid");
	mu_assert_null(rz_core_com_guid_lookup(core, "00021401-0000-0000-c000-000000000046x"), "trailing char");
	mu_assert_null(rz_core_com_guid_lookup(core, "00021401x0000-0000-c000-000000000046"), "bad hyphen");
	mu_assert_null(rz_core_com_guid_lookup(core, "zzzzzzzz-0000-0000-c000-000000000046"), "bad hex");
	rz_core_com_guid_hit_free(NULL);

	RzCoreFile *fh = rz_core_file_open(core, "malloc://64", RZ_PERM_RW, 0);
	mu_assert_notnull(fh, "open malloc buffer");
	rz_core_bin_load(core, NULL, 0);

	// Two copies of CLSID_ShellLink + one IID_IUnknown at offsets 0, 16, 32
	const ut8 raw[64] = {
		// 0x00: CLSID_ShellLink {00021401-0000-0000-c000-000000000046}
		0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
		// 0x10: duplicate CLSID_ShellLink
		0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
		// 0x20: IID_IUnknown {00000000-0000-0000-c000-000000000046}
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
		// 0x30: zero padding (must not match)
		0x00
	};
	mu_assert_true(rz_io_write_at(core->io, 0, raw, sizeof(raw)), "write GUID bytes");

	RzPVector *hits = rz_core_com_guid_scan(core, false);
	mu_assert_notnull(hits, "scan without annotate");
	mu_assert_eq(rz_pvector_len(hits), 3, "3 GUID hits expected");
	mu_assert_null(rz_flag_get(core->flags, "guid.CLSID_ShellLink"), "annotate=false must not set flags");
	rz_pvector_free(hits);

	rz_flag_space_set(core->flags, "symbols");
	hits = rz_core_com_guid_scan(core, true);
	mu_assert_notnull(hits, "scan with annotate");
	mu_assert_eq(rz_pvector_len(hits), 3, "3 GUID hits with annotate");
	const RzSpace *cur_fs = rz_flag_space_cur(core->flags);
	mu_assert_notnull(cur_fs, "flagspace restored");
	mu_assert_streq(cur_fs->name, "symbols", "previous flagspace preserved");
	RzFlagItem *f0 = rz_flag_get(core->flags, "guid.CLSID_ShellLink");
	mu_assert_notnull(f0, "first CLSID_ShellLink flag");
	mu_assert_eq(f0->offset, 0x0, "first flag offset");
	RzFlagItem *f1 = rz_flag_get(core->flags, "guid.CLSID_ShellLink.0x10");
	mu_assert_notnull(f1, "duplicate CLSID_ShellLink suffixed flag");
	mu_assert_eq(f1->offset, 0x10, "duplicate flag offset");
	RzFlagItem *f2 = rz_flag_get(core->flags, "guid.IID_IUnknown");
	mu_assert_notnull(f2, "IID_IUnknown flag");
	mu_assert_eq(f2->offset, 0x20, "IID_IUnknown offset");
	const char *cmt = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, 0x0);
	mu_assert_streq(cmt, "COM GUID: CLSID_ShellLink ({00021401-0000-0000-c000-000000000046})", "comment set");
	rz_pvector_free(hits);

	// Physical mode (io.va = false) scans raw IO without relying on VA maps
	rz_config_set_b(core->config, "io.va", false);
	hits = rz_core_com_guid_scan(core, false);
	mu_assert_notnull(hits, "scan in physical mode");
	mu_assert_eq(rz_pvector_len(hits), 3, "3 GUID hits in physical mode");
	rz_pvector_free(hits);
	rz_config_set_b(core->config, "io.va", true);

	mu_assert_eq(rz_core_cmd0_rzshell(core, "aag"), RZ_CMD_STATUS_OK, "aag succeeds");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aagq"), RZ_CMD_STATUS_OK, "aagq succeeds");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aagj"), RZ_CMD_STATUS_OK, "aagj succeeds");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aagt"), RZ_CMD_STATUS_OK, "aagt succeeds");

	rz_core_free(core);
	mu_end;
}

static bool test_com_interface_vtables_and_vcalls(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);

	// 1. Explicit define of IShellLinkW (64-bit) -> IUnknown + IShellLinkWVtbl (21 slots) + IShellLinkW + RzAnalysisClass
	mu_assert_true(rz_core_com_interface_define(core, "IShellLinkW"), "define IShellLinkW");
	mu_assert_false(rz_core_com_interface_define(core, "INonExistentComIface"), "unknown iface returns false");

	RzTypeDB *tdb = rz_analysis_get_type_db(core->analysis);
	RzBaseType *vt = rz_type_db_get_struct(tdb, "IShellLinkWVtbl");
	mu_assert_notnull(vt, "IShellLinkWVtbl defined");
	mu_assert_eq(rz_vector_len(&vt->struct_data.members), 21, "IShellLinkW has 3 IUnknown + 18 methods");
	RzTypeStructMember *m3 = rz_vector_index_ptr(&vt->struct_data.members, 3);
	mu_assert_streq(m3->name, "GetPath", "slot 3 is GetPath");
	mu_assert_eq(m3->offset, 24, "slot 3 offset is 0x18 on 64-bit");
	mu_assert_notnull(rz_type_db_get_struct(tdb, "IShellLinkW"), "IShellLinkW struct defined");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "IShellLinkW"), "IShellLinkW class created");
	mu_assert_true(rz_analysis_class_exists(core->analysis, "IUnknown"), "IUnknown base class created");

	// 2. Define all interfaces via aagc all
	RzPVector *all = rz_core_com_interface_recover(core, "all");
	mu_assert_notnull(all, "recover all COM specs");
	mu_assert_true(rz_pvector_len(all) >= 20, "at least 20 COM interfaces defined");
	rz_pvector_free(all);

	// 3. Scan in-memory binary with IID_IShellLinkW + function calling [rax + 0x18] (GetPath)
	RzCoreFile *fh = rz_core_file_open(core, "malloc://256", RZ_PERM_RWX, 0);
	mu_assert_notnull(fh, "open malloc buffer");
	rz_core_bin_load(core, NULL, 0);
	// x86-64 function at 0x00:
	//   0x00: 48 8d 05 79 00 00 00  lea rax, [rip + 0x79]  (-> 0x80 = IID_IShellLinkW)
	//   0x07: ff 50 18              call qword [rax + 0x18] (slot 3 = GetPath)
	//   0x0a: c3                    ret
	const ut8 code[] = { 0x48, 0x8d, 0x05, 0x79, 0x00, 0x00, 0x00, 0xff, 0x50, 0x18, 0xc3 };
	// IID_IShellLinkW {000214f9-0000-0000-c000-000000000046} at 0x80
	const ut8 iid_shelllinkw[16] = {
		0xf9, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46
	};
	mu_assert_true(rz_io_write_at(core->io, 0x0, code, sizeof(code)), "write x86-64 code");
	mu_assert_true(rz_io_write_at(core->io, 0x80, iid_shelllinkw, sizeof(iid_shelllinkw)), "write IID_IShellLinkW");
	rz_core_analysis_fcn(core, 0x0, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	rz_analysis_xrefs_set(core->analysis, 0x0, 0x80, RZ_ANALYSIS_XREF_TYPE_DATA);

	RzPVector *hits = rz_core_com_interface_recover(core, NULL);
	mu_assert_notnull(hits, "scan & recover COM interfaces");
	mu_assert_eq(rz_pvector_len(hits), 1, "1 COM interface recovered from IID_IShellLinkW");
	RzCoreComIfaceHit *h0 = rz_pvector_at(hits, 0);
	mu_assert_streq(h0->name, "IShellLinkW", "matched IShellLinkW");
	mu_assert_eq(h0->calls_annotated, 1, "annotated 1 COM vcall");
	rz_pvector_free(hits);

	const char *vcmt = rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, 0x7);
	mu_assert_notnull(vcmt, "vcall comment set at 0x7");
	mu_assert_streq(vcmt, "COM vcall: IShellLinkW::GetPath (+0x18)", "resolved IShellLinkW::GetPath");

	mu_assert_eq(rz_core_cmd0_rzshell(core, "aagc"), RZ_CMD_STATUS_OK, "aagc succeeds");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aagcj"), RZ_CMD_STATUS_OK, "aagcj succeeds");
	mu_assert_eq(rz_core_cmd0_rzshell(core, "aagc IWbemLocator"), RZ_CMD_STATUS_OK, "aagc IWbemLocator succeeds");
	rz_core_com_iface_hit_free(NULL);

	rz_core_free(core);
	mu_end;
}

static bool test_com_interface_edge_cases(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);

	// 1. INetFwPolicy2Vtbl: 7 IDispatch + 22 own methods = 29 slots matching Windows netfw.h
	mu_assert_true(rz_core_com_interface_define(core, "INetFwPolicy2"), "define INetFwPolicy2");
	RzTypeDB *tdb = rz_analysis_get_type_db(core->analysis);
	RzBaseType *fw = rz_type_db_get_struct(tdb, "INetFwPolicy2Vtbl");
	mu_assert_notnull(fw, "INetFwPolicy2Vtbl defined");
	mu_assert_eq(rz_vector_len(&fw->struct_data.members), 29, "INetFwPolicy2 has 29 slots");
	RzTypeStructMember *m14 = rz_vector_index_ptr(&fw->struct_data.members, 14);
	RzTypeStructMember *m15 = rz_vector_index_ptr(&fw->struct_data.members, 15);
	RzTypeStructMember *m16 = rz_vector_index_ptr(&fw->struct_data.members, 16);
	RzTypeStructMember *m17 = rz_vector_index_ptr(&fw->struct_data.members, 17);
	RzTypeStructMember *m18 = rz_vector_index_ptr(&fw->struct_data.members, 18);
	RzTypeStructMember *m22 = rz_vector_index_ptr(&fw->struct_data.members, 22);
	RzTypeStructMember *m23 = rz_vector_index_ptr(&fw->struct_data.members, 23);
	RzTypeStructMember *m27 = rz_vector_index_ptr(&fw->struct_data.members, 27);
	RzTypeStructMember *m28 = rz_vector_index_ptr(&fw->struct_data.members, 28);
	mu_assert_streq(m14->name, "get_NotificationsDisabled", "slot 14");
	mu_assert_streq(m15->name, "put_NotificationsDisabled", "slot 15");
	mu_assert_streq(m16->name, "get_UnicastResponsesToMulticastBroadcastDisabled", "slot 16");
	mu_assert_streq(m17->name, "put_UnicastResponsesToMulticastBroadcastDisabled", "slot 17");
	mu_assert_streq(m18->name, "get_Rules", "slot 18");
	mu_assert_eq(m18->offset, 0x90, "slot 18 offset on 64-bit");
	mu_assert_streq(m22->name, "RestoreLocalFirewallDefaults", "slot 22");
	mu_assert_streq(m23->name, "get_DefaultInboundAction", "slot 23");
	mu_assert_streq(m27->name, "get_IsRuleGroupCurrentlyEnabled", "slot 27");
	mu_assert_streq(m28->name, "get_LocalPolicyModifyState", "slot 28");

	// 2. Duplicate IIDs, repeated xrefs in one function, base-reg filtering, io.ff=false, oversized bb
	RzCoreFile *fh = rz_core_file_open(core, "malloc://256", RZ_PERM_RWX, 0);
	mu_assert_notnull(fh, "open malloc buffer");
	rz_core_bin_load(core, NULL, 0);
	rz_config_set_b(core->config, "io.ff", false);

	// 0x00: 48 8d 05 89 00 00 00  lea rax, [rip + 0x89]  (-> 0x90 = 2nd IID copy)
	// 0x07: ff 54 24 18           call qword [rsp + 0x18] (must NOT annotate)
	// 0x0b: ff 55 18              call qword [rbp + 0x18] (must NOT annotate)
	// 0x0e: ff 15 18 00 00 00     call qword [rip + 0x18] (must NOT annotate)
	// 0x14: ff 50 18              call qword [rax + 0x18] (slot 3 = GetPath)
	// 0x17: 48 8d 05 72 00 00 00  lea rax, [rip + 0x72]  (-> 0x90, 2nd xref in same fcn)
	// 0x1e: ff 50 20              call qword [rax + 0x20] (slot 4 = GetIDList)
	// 0x21: c3                    ret
	const ut8 code[] = {
		0x48, 0x8d, 0x05, 0x89, 0x00, 0x00, 0x00,
		0xff, 0x54, 0x24, 0x18,
		0xff, 0x55, 0x18,
		0xff, 0x15, 0x18, 0x00, 0x00, 0x00,
		0xff, 0x50, 0x18,
		0x48, 0x8d, 0x05, 0x72, 0x00, 0x00, 0x00,
		0xff, 0x50, 0x20,
		0xc3
	};
	// IID_IShellLinkW {000214f9-0000-0000-c000-000000000046} at 0x80 (unreferenced) and 0x90 (referenced)
	const ut8 iid_shelllinkw[16] = {
		0xf9, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46
	};
	// Unanalyzed xref near end of mapped region (0xf8 -> 0x100 boundary) with io.ff=false
	const ut8 tail_code[] = { 0x90, 0xff, 0x50, 0x28, 0xc3 };
	mu_assert_true(rz_io_write_at(core->io, 0x0, code, sizeof(code)), "write code");
	mu_assert_true(rz_io_write_at(core->io, 0x80, iid_shelllinkw, sizeof(iid_shelllinkw)), "write unref IID");
	mu_assert_true(rz_io_write_at(core->io, 0x90, iid_shelllinkw, sizeof(iid_shelllinkw)), "write ref IID");
	mu_assert_true(rz_io_write_at(core->io, 0xf8, tail_code, sizeof(tail_code)), "write tail code");

	rz_core_analysis_fcn(core, 0x0, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	rz_analysis_xrefs_set(core->analysis, 0x0, 0x90, RZ_ANALYSIS_XREF_TYPE_DATA);
	rz_analysis_xrefs_set(core->analysis, 0x17, 0x90, RZ_ANALYSIS_XREF_TYPE_DATA);
	rz_analysis_xrefs_set(core->analysis, 0xf8, 0x90, RZ_ANALYSIS_XREF_TYPE_DATA);
	rz_analysis_xrefs_set(core->analysis, UT64_MAX, 0x90, RZ_ANALYSIS_XREF_TYPE_DATA);

	RzAnalysisFunction *fcn = rz_analysis_get_fcn_in(core->analysis, 0x0, 0);
	mu_assert_notnull(fcn, "function created");
	RzAnalysisBlock *bb = rz_pvector_at(fcn->bbs, 0);
	mu_assert_notnull(bb, "basic block exists");

	// First pass: normal bb->size so 0xf8 exercises the unanalyzed tail window with io.ff=false
	RzPVector *hits = rz_core_com_interface_recover(core, NULL);
	mu_assert_notnull(hits, "recover hits");
	mu_assert_eq(rz_pvector_len(hits), 1, "1 deduplicated IShellLinkW hit");
	RzCoreComIfaceHit *h0 = rz_pvector_at(hits, 0);
	mu_assert_streq(h0->name, "IShellLinkW", "matched IShellLinkW");
	mu_assert_eq(h0->calls_annotated, 3, "annotated 2 in fcn + 1 in tail window");
	rz_pvector_free(hits);

	// Second pass: oversized bb->size (bit 31 set) is safely clamped without OOB/hang
	const ut64 orig_bb_size = bb->size;
	bb->size = 0x80000000ULL;
	hits = rz_core_com_interface_recover(core, NULL);
	bb->size = orig_bb_size;
	mu_assert_notnull(hits, "recover hits with oversized bb");
	mu_assert_eq(rz_pvector_len(hits), 1, "1 hit with oversized bb");
	rz_pvector_free(hits);

	mu_assert_null(rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, 0x07), "rsp call ignored");
	mu_assert_null(rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, 0x0b), "rbp call ignored");
	mu_assert_null(rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, 0x0e), "rip call ignored");
	mu_assert_streq(rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, 0x14),
		"COM vcall: IShellLinkW::GetPath (+0x18)", "first vcall annotated");
	mu_assert_streq(rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, 0x1e),
		"COM vcall: IShellLinkW::GetIDList (+0x20)", "second vcall after repeated xref annotated");
	mu_assert_streq(rz_meta_get_string(core->analysis, RZ_META_TYPE_COMMENT, 0xf9),
		"COM vcall: IShellLinkW::SetIDList (+0x28)", "tail vcall annotated");

	rz_core_free(core);
	mu_end;
}

bool test_cfg_no_shell(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core new");
	mu_assert_true(rz_config_get_b(core->config, "cfg.shell"), "cfg.shell defaults to true");
	mu_assert_false(core->no_shell, "no_shell defaults to false");

	// Pre-set external pager & tee before latching cfg.shell=false; both must be cleared on latch.
	mu_assert_notnull(rz_config_set(core->config, "scr.pager", "/bin/cat"), "pre-set external pager");
	mu_assert_notnull(rz_config_set(core->config, "scr.tee", "/tmp/rz_no_shell_tee"), "pre-set scr.tee");
	mu_assert_eq(rz_core_cmd_rzshell(core, "e cfg.shell=false", 0), RZ_CMD_STATUS_OK, "disable cfg.shell");
	mu_assert_true(core->no_shell, "no_shell latched true");
	mu_assert_false(rz_config_get_b(core->config, "cfg.shell"), "cfg.shell is false");
	mu_assert_streq(rz_config_get(core->config, "scr.pager"), "", "external pager cleared on latch");
	mu_assert_streq(rz_config_get(core->config, "scr.tee"), "", "scr.tee cleared on latch");

	// One-way latch: cannot re-enable
	mu_assert_false(rz_config_set_b(core->config, "cfg.shell", true), "cannot re-enable via API");
	mu_assert_true(core->no_shell, "no_shell remains true");

	// External pager and scr.tee blocked, internal pager ("..") and "" still allowed
	mu_assert_null(rz_config_set(core->config, "scr.pager", "/bin/sh"), "external pager rejected");
	mu_assert_notnull(rz_config_set(core->config, "scr.pager", ".."), "internal pager allowed");
	mu_assert_notnull(rz_config_set(core->config, "scr.pager", ""), "empty pager allowed");
	mu_assert_null(rz_config_set(core->config, "scr.tee", "/tmp/rz_no_shell_tee"), "scr.tee rejected");

	// External editor blocked even when interactive + cfg.editor set
	rz_config_set_b(core->config, "scr.interactive", true);
	rz_config_set(core->config, "cfg.editor", "true");
	mu_assert_null(rz_core_editor(core, NULL, "hello"), "rz_core_editor blocked under cfg.shell=false");
	rz_config_set_b(core->config, "scr.interactive", false);

	// Debugger, debug IO URIs, ood, and setup_debugger blocked
	mu_assert_false(rz_config_set_b(core->config, "cfg.debug", true), "cannot enable cfg.debug");
	mu_assert_null(rz_core_file_open(core, "dbg:///bin/true", RZ_PERM_R, 0), "dbg:// URI open blocked");
	mu_assert_null(rz_core_file_open(core, "self://", RZ_PERM_R, 0), "self:// URI open blocked");
	mu_assert_false(rz_core_setup_debugger(core, "native", true), "rz_core_setup_debugger blocked");

	// Shell escapes, pipes, redirects, script interpreters (.c, #!), and R! blocked
	mu_assert_eq(rz_core_cmd_rzshell(core, "!true", 0), RZ_CMD_STATUS_ERROR, "! blocked");
	mu_assert_eq(rz_core_cmd_rzshell(core, "!!true", 0), RZ_CMD_STATUS_ERROR, "!! blocked");
	mu_assert_eq(rz_core_cmd_rzshell(core, "echo hi | cat", 0), RZ_CMD_STATUS_ERROR, "| pipe blocked");
	mu_assert_eq(rz_core_cmd_rzshell(core, "echo hi > /tmp/rz_no_shell_should_not_exist", 0), RZ_CMD_STATUS_ERROR, "> redirect blocked");
	mu_assert_eq(rz_core_cmd_rzshell(core, "echo hi >> /tmp/rz_no_shell_should_not_exist", 0), RZ_CMD_STATUS_ERROR, ">> redirect blocked");
	mu_assert_false(rz_file_exists("/tmp/rz_no_shell_should_not_exist"), "redirect target not created");
	mu_assert_eq(rz_core_cmd_rzshell(core, "#!c", 0), RZ_CMD_STATUS_ERROR, "#! blocked");
	mu_assert_eq(rz_core_cmd_rzshell(core, "R! id", 0), RZ_CMD_STATUS_ERROR, "R! blocked");
	mu_assert_false(rz_core_run_script(core, "/nonexistent_rz_no_shell.c"), ".c script execution blocked");
	mu_assert_eq(rz_core_cmd_command(core, "true"), -1, "rz_core_cmd_command blocked");

	// Project load must not re-enable cfg.shell
	Sdb *db = sdb_new0();
	mu_assert_notnull(db, "sdb");
	rz_serialize_core_save(db, core, NULL);
	Sdb *cfg_db = sdb_ns(db, "config", false);
	mu_assert_notnull(cfg_db, "cfg_db");
	sdb_set(cfg_db, "cfg.shell", "true");
	mu_assert_true(rz_serialize_core_load(db, core, false, NULL, NULL), "serialize load ok");
	mu_assert_true(core->no_shell, "project load cannot clear no_shell");
	mu_assert_false(rz_config_get_b(core->config, "cfg.shell"), "project load cannot re-enable cfg.shell");
	sdb_free(db);

	// Reopening via ooc must preserve no_shell latch and cfg.shell=false
	char *tmp_path = rz_file_temp("rz-no-shell-ooc");
	mu_assert_notnull(tmp_path, "temp path");
	const ut8 payload[] = { 0x90, 0x90, 0x90, 0xc3 };
	mu_assert_true(rz_file_dump(tmp_path, payload, (int)sizeof(payload), false), "dump temp file");
	mu_assert_true(rz_core_file_open_load(core, tmp_path, 0, RZ_PERM_R, false), "open temp file");
	rz_core_file_reopen_debug(core, NULL);
	mu_assert_false(rz_config_get_b(core->config, "cfg.debug"), "ood blocked under cfg.shell=false");
	rz_core_task_sync_begin(&core->tasks);
	mu_assert_eq(rz_core_cmd0_rzshell(core, "ooc"), RZ_CMD_STATUS_OK, "ooc succeeds");
	mu_assert_true(core->no_shell, "ooc preserves no_shell");
	mu_assert_false(rz_config_get_b(core->config, "cfg.shell"), "ooc preserves cfg.shell=false");
	mu_assert_eq(rz_core_cmd_rzshell(core, "!true", 0), RZ_CMD_STATUS_ERROR, "! still blocked after ooc");
	rz_core_task_sync_end(&core->tasks);
	rz_file_rm(tmp_path);
	free(tmp_path);

	// Normal commands and internal grep (~) still work
	mu_assert_eq(rz_core_cmd_rzshell(core, "echo ok~ok", 0), RZ_CMD_STATUS_OK, "normal command with ~ grep still works");

	// Direct rz_core_fini + rz_core_init resets no_shell cleanly (no stale struct state)
	rz_core_fini(core);
	rz_core_init(core);
	mu_assert_false(core->no_shell, "rz_core_init resets no_shell");
	mu_assert_true(rz_config_get_b(core->config, "cfg.shell"), "rz_core_init resets cfg.shell");
	rz_core_free(core);
	mu_end;
}

bool test_core_obf_opaque_and_fold(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core new");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://256", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc");
	rz_core_bin_load(core, "malloc://256", 0);
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);

	// 1) self_zero: xor eax, eax (31 c0); jz +1 (74 01); ret (c3); nop (90); ret (c3)
	static const ut8 self_zero[] = { 0x31, 0xc0, 0x74, 0x01, 0xc3, 0x90, 0xc3 };
	// 2) complementary_pair (SmokeLoader-style): jz +3 (74 03); jnz +1 (75 01); 0xe8; ret (c3)
	static const ut8 comp_pair[] = { 0x74, 0x03, 0x75, 0x01, 0xe8, 0xc3 };
	// 3) non-opaque control: test eax, eax (85 c0); jz +1 (74 01); ret (c3); nop (90); ret (c3)
	static const ut8 normal_br[] = { 0x85, 0xc0, 0x74, 0x01, 0xc3, 0x90, 0xc3 };

	mu_assert_true(rz_io_write_at(core->io, 0x00, self_zero, sizeof(self_zero)), "write self_zero");
	mu_assert_true(rz_io_write_at(core->io, 0x40, comp_pair, sizeof(comp_pair)), "write comp_pair");
	mu_assert_true(rz_io_write_at(core->io, 0x80, normal_br, sizeof(normal_br)), "write normal_br");

	rz_core_cmd_rzshell(core, "af @ 0x00; af @ 0x40; af @ 0x80", 0);

	char *json = rz_core_cmd_str(core, "aaoj");
	mu_assert_notnull(json, "aaoj output");
	mu_assert("detects self_zero", strstr(json, "\"self_zero\"") != NULL);
	mu_assert("detects complementary_pair", strstr(json, "\"complementary_pair\"") != NULL);
	mu_assert("does not flag normal branch at 0x80", strstr(json, "\"offset\":128") == NULL);
	free(json);

	// Fold with aaof and verify dead edge removed on bb at 0x00
	char *fjson = rz_core_cmd_str(core, "aaofj");
	mu_assert_notnull(fjson, "aaofj output");
	mu_assert("marks folded", strstr(fjson, "\"folded\":true") != NULL);
	free(fjson);

	RzAnalysisBlock *bb0 = rz_analysis_get_block_at(core->analysis, 0x00);
	mu_assert_notnull(bb0, "bb0");
	mu_assert_eq(bb0->jump, 0x05, "bb0 keeps taken target 0x05");
	mu_assert_eq(bb0->fail, UT64_MAX, "bb0 dead fail edge folded");

	rz_core_free(core);
	mu_end;
}

bool test_core_obf_raw_scan_and_patch(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core new");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://128", RZ_PERM_RWX, 0);
	mu_assert_notnull(cf, "open malloc");
	rz_core_bin_load(core, "malloc://128", 0);
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);

	// SmokeLoader-style short jcc pair: 74 06 75 04 82 79 49 11 c3
	static const ut8 seq[] = { 0x74, 0x06, 0x75, 0x04, 0x82, 0x79, 0x49, 0x11, 0xc3 };
	mu_assert_true(rz_io_write_at(core->io, 0x10, seq, sizeof(seq)), "write seq");

	// Without any `af` analysis, aaosj finds the raw pair
	char *sjson = rz_core_cmd_str(core, "aaosj");
	mu_assert_notnull(sjson, "aaosj");
	mu_assert("finds short_jcc_pair", strstr(sjson, "\"short_jcc_pair\"") != NULL);
	mu_assert("addr 0x10", strstr(sjson, "\"addr\":16") != NULL);
	mu_assert("junk_size 4", strstr(sjson, "\"junk_size\":4") != NULL);
	mu_assert("not patched yet", strstr(sjson, "\"patched\":false") != NULL);
	free(sjson);

	// Patch with aaospj (malloc:// is RWX)
	char *pjson = rz_core_cmd_str(core, "aaospj");
	mu_assert_notnull(pjson, "aaospj");
	mu_assert("patched true", strstr(pjson, "\"patched\":true") != NULL);
	free(pjson);

	ut8 after[9] = { 0 };
	mu_assert_true(rz_io_read_at_mapped(core->io, 0x10, after, sizeof(after)), "read patched");
	static const ut8 expected[] = { 0xeb, 0x06, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3 };
	mu_assert_memeq(after, expected, sizeof(expected), "patched to eb 06 + 6 nops");

	// 16-bit x86 must not match or patch 32-bit near Jcc (0F 84 rel32) pairs
	rz_config_set_i(core->config, "asm.bits", 16);
	static const ut8 near_seq[] = {
		0x0f, 0x84, 0x0a, 0x00, 0x00, 0x00,
		0x0f, 0x85, 0x04, 0x00, 0x00, 0x00,
		0x90, 0x90, 0x90, 0x90, 0xc3
	};
	mu_assert_true(rz_io_write_at(core->io, 0x40, near_seq, sizeof(near_seq)), "write near_seq");
	char *near16 = rz_core_cmd_str(core, "aaosj");
	mu_assert_notnull(near16, "aaosj 16-bit");
	mu_assert("16-bit skips near_jcc_pair", strstr(near16, "\"near_jcc_pair\"") == NULL);
	free(near16);

	rz_config_set_i(core->config, "asm.bits", 64);
	char *near64 = rz_core_cmd_str(core, "aaosj");
	mu_assert_notnull(near64, "aaosj 64-bit");
	mu_assert("64-bit finds near_jcc_pair", strstr(near64, "\"near_jcc_pair\"") != NULL);
	free(near64);

	rz_core_free(core);
	mu_end;
}

static const RzCmdDescHelp expire_timeout_help = {
	.summary = "simulate a breakable command hitting cmd.timeout",
	.args = no_args,
};

static RzCmdStatus expire_timeout_handler(RzCore *core, int argc, const char **argv) {
	(void)argc;
	(void)argv;
	// Mirror interruptible commands (pd, aa, /x) that push/pop their own break frame.
	rz_interrupt_break_push(core->intr, NULL, NULL);
	if (core->intr->timeout != 0) {
		core->intr->timeout = 1;
	}
	(void)rz_interrupt_is_breaked(core->intr);
	rz_interrupt_break_pop(core->intr);
	return RZ_CMD_STATUS_OK;
}

static RzCmdStatus expire_timeout_modes_handler(RzCore *core, int argc, const char **argv, RzOutputMode mode) {
	(void)argc;
	(void)argv;
	if (mode == RZ_OUTPUT_MODE_JSON) {
		rz_cons_print(core->cons, "{}");
	}
	rz_interrupt_break_push(core->intr, NULL, NULL);
	if (core->intr->timeout != 0) {
		core->intr->timeout = 1;
	}
	(void)rz_interrupt_is_breaked(core->intr);
	rz_interrupt_break_pop(core->intr);
	return RZ_CMD_STATUS_OK;
}

bool test_cmd_timeout(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core new");
	mu_assert_eq(rz_config_get_i(core->config, "cmd.timeout"), 0, "cmd.timeout defaults to 0");
	mu_assert_eq(core->cmd_timeout, 0, "core->cmd_timeout defaults to 0");

	RzCmdDesc *cd = rz_cmd_desc_argv_new(core->rcmd, rz_cmd_get_root(core->rcmd),
		"test_expire_timeout", expire_timeout_handler, &expire_timeout_help);
	mu_assert_notnull(cd, "register test_expire_timeout");
	RzCmdDesc *cd_modes = rz_cmd_desc_argv_modes_new(core->rcmd, rz_cmd_get_root(core->rcmd),
		"test_expire_json", RZ_OUTPUT_MODE_STANDARD | RZ_OUTPUT_MODE_JSON,
		expire_timeout_modes_handler, &expire_timeout_help);
	mu_assert_notnull(cd_modes, "register test_expire_json");

	// Negative values are rejected by cb_cmdtimeout
	rz_config_set_i(core->config, "cmd.timeout", (ut64)-1);
	mu_assert_eq(rz_config_get_i(core->config, "cmd.timeout"), 0, "negative cmd.timeout rejected");

	// Fast command succeeds and leaves no stale timeout/breaked state
	rz_config_set_i(core->config, "cmd.timeout", 5);
	mu_assert_eq(core->cmd_timeout, 5, "core->cmd_timeout cached");
	mu_assert_eq(rz_core_cmd_rzshell(core, "echo ok", 0), RZ_CMD_STATUS_OK, "fast command ok");
	mu_assert_eq(core->intr->timeout, 0, "timeout cleared after command");
	mu_assert_false(core->intr->is_breaked, "is_breaked false after command");
	mu_assert_false(core->intr->is_timed_out, "is_timed_out false after command");

	// Timeout expiry under split_lines=false (rz_core_cmd_rzshell / rz_core_cmd_str)
	// survives inner rz_interrupt_break_push/pop and reports RZ_CMD_STATUS_ERROR
	mu_assert_eq(rz_core_cmd_rzshell(core, "test_expire_timeout", 0), RZ_CMD_STATUS_ERROR,
		"timed-out single command returns ERROR");
	mu_assert_true(core->last_cmd_timed_out, "last_cmd_timed_out true after expiry");
	mu_assert_eq(core->intr->timeout, 0, "timeout cleared after expiry");
	mu_assert_false(core->intr->is_breaked, "is_breaked cleared after expiry");
	mu_assert_false(core->intr->is_timed_out, "is_timed_out cleared after expiry");
	mu_assert_eq(rz_core_cmd_rzshell(core, "echo recovered", 0), RZ_CMD_STATUS_OK,
		"session remains usable after timeout");
	mu_assert_false(core->last_cmd_timed_out, "last_cmd_timed_out cleared after next command");

	// Timeout expiry under split_lines=true (rz_core_cmd_lines_rzshell) returns ERROR
	// and leaves subsequent commands runnable with fresh deadlines
	mu_assert_eq(rz_core_cmd_lines_rzshell(core, "test_expire_timeout\necho after"),
		RZ_CMD_STATUS_ERROR, "timed-out script returns ERROR");
	mu_assert_true(core->last_cmd_timed_out, "last_cmd_timed_out true after timed-out script");
	mu_assert_eq(core->intr->timeout, 0, "script timeout cleared");
	mu_assert_false(core->intr->is_breaked, "script is_breaked cleared");

	// Empty / parse-error command clears stale last_cmd_timed_out
	mu_assert_eq(rz_core_cmd_rzshell(core, "", 0), RZ_CMD_STATUS_OK, "empty command ok");
	mu_assert_false(core->last_cmd_timed_out, "empty command clears last_cmd_timed_out");

	// Tighter outer timeout is preserved on fast commands
	ut64 outer = rz_time_now_mono() + 100000; // 100ms
	core->intr->timeout = outer;
	mu_assert_eq(rz_core_cmd_rzshell(core, "echo ok", 0), RZ_CMD_STATUS_OK, "nested fast command ok");
	mu_assert_eq(core->intr->timeout, outer, "tighter outer timeout preserved");
	core->intr->timeout = 0;

	// Nested tighter inner timeout expires without leaking is_breaked to outer scope
	ut64 outer_long = rz_time_now_mono() + (ut64)60 * RZ_USEC_PER_SEC;
	core->intr->timeout = outer_long;
	mu_assert_eq(rz_core_cmd_rzshell(core, "test_expire_timeout", 0), RZ_CMD_STATUS_ERROR,
		"tighter inner timeout returns ERROR");
	mu_assert_eq(core->intr->timeout, outer_long, "outer timeout restored after inner expiry");
	mu_assert_false(core->intr->is_breaked, "outer is_breaked not leaked after inner expiry");
	core->intr->timeout = 0;

	// aa (rz_core_perform_auto_analysis) preserves active cmd.timeout deadline
	ut64 saved_outer = rz_time_now_mono() + (ut64)60 * RZ_USEC_PER_SEC;
	core->intr->timeout = saved_outer;
	rz_core_perform_auto_analysis(core, RZ_CORE_ANALYSIS_SIMPLE);
	mu_assert_eq(core->intr->timeout, saved_outer, "aa preserves outer timeout when analysis.timeout=0");
	core->intr->timeout = 0;

	// Temporary @e:cmd.timeout=N arms deadline even when global cmd.timeout=0
	rz_config_set_i(core->config, "cmd.timeout", 0);
	mu_assert_eq(rz_core_cmd_rzshell(core, "test_expire_timeout @e:cmd.timeout=5", 0),
		RZ_CMD_STATUS_ERROR, "@e:cmd.timeout arms deadline");
	mu_assert_true(core->last_cmd_timed_out, "@e:cmd.timeout sets last_cmd_timed_out");
	mu_assert_eq(core->cmd_timeout, 0, "@e:cmd.timeout restored to 0");
	mu_assert_eq(core->intr->timeout, 0, "@e:cmd.timeout cleared intr->timeout");
	mu_assert_false(core->intr->is_breaked, "@e:cmd.timeout cleared is_breaked");

	// cfg.json.status=true must report an error object (never {"error":null}) when a JSON command times out
	rz_config_set_i(core->config, "cmd.timeout", 5);
	rz_config_set_b(core->config, "cfg.json.status", true);
	rz_cons_reset(core->cons);
	mu_assert_eq(rz_core_cmd_rzshell(core, "test_expire_jsonj", 0), RZ_CMD_STATUS_ERROR,
		"timed-out JSON command returns ERROR");
	const char *json_out = rz_cons_get_buffer(core->cons);
	mu_assert_notnull(json_out, "json output present");
	mu_assert_null(strstr(json_out, "\"error\":null"), "timed-out JSON command must not emit error:null");
	mu_assert_notnull(strstr(json_out, "\"error\":{"), "timed-out JSON command emits structured error");
	rz_cons_reset(core->cons);
	rz_config_set_b(core->config, "cfg.json.status", false);

	// Overflow-guarded large value is accepted and cleared
	rz_config_set_i(core->config, "cmd.timeout", ST64_MAX);
	mu_assert_eq(rz_core_cmd_rzshell(core, "echo still_alive", 0), RZ_CMD_STATUS_OK, "large timeout clamped");
	mu_assert_eq(core->intr->timeout, 0, "large timeout cleared after command");
	rz_config_set_i(core->config, "cmd.timeout", 0);
	rz_core_free(core);
	mu_end;
}

bool test_core_rpc_dispatch_and_framing(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");

	// 1. ping
	bool should_exit = true;
	char *resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}", &should_exit);
	mu_assert_notnull(resp, "ping resp");
	mu_assert_false(should_exit, "ping does not exit");
	mu_assert_notnull(strstr(resp, "\"pong\":true"), "ping pong");
	mu_assert_notnull(strstr(resp, "\"id\":1"), "ping id 1");
	free(resp);

	// 2. cmd with string params and max_bytes truncation
	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":\"req-2\",\"method\":\"cmd\",\"params\":{\"cmd\":\"echo hello_world_12345\",\"max_bytes\":5}}", &should_exit);
	mu_assert_notnull(resp, "cmd resp");
	mu_assert_notnull(strstr(resp, "\"id\":\"req-2\""), "string id mirrored");
	mu_assert_notnull(strstr(resp, "\"output\":\"hello\""), "truncated to 5 bytes");
	mu_assert_notnull(strstr(resp, "\"truncated\":true"), "truncated flag true");
	free(resp);

	// 3. cmdj with valid JSON output (native embedded data) and non-JSON fallback
	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"cmdj\",\"params\":\"omlj\"}", &should_exit);
	mu_assert_notnull(resp, "cmdj resp");
	mu_assert_notnull(strstr(resp, "\"json_valid\":true"), "cmdj json_valid true");
	mu_assert_notnull(strstr(resp, "\"data\":["), "cmdj embeds native json array");
	free(resp);

	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"cmdj\",\"params\":\"echo not_json\"}", &should_exit);
	mu_assert_notnull(resp, "cmdj fallback resp");
	mu_assert_notnull(strstr(resp, "\"json_valid\":false"), "cmdj fallback json_valid false");
	free(resp);

	// 3b. cmdj rejects trailing garbage, emits json_valid:false on truncation, and compacts multi-line JSON
	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":40,\"method\":\"cmdj\",\"params\":\"echo 123 garbage\"}", &should_exit);
	mu_assert_notnull(resp, "cmdj trailing garbage resp");
	mu_assert_notnull(strstr(resp, "\"json_valid\":false"), "trailing garbage rejected");
	free(resp);

	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":41,\"method\":\"cmdj\",\"params\":{\"cmd\":\"echo [1,2,3,4,5]\",\"max_bytes\":4}}", &should_exit);
	mu_assert_notnull(resp, "cmdj array truncated resp");
	mu_assert_notnull(strstr(resp, "\"truncated\":true"), "cmdj array truncated true");
	mu_assert_notnull(strstr(resp, "\"json_valid\":true"), "cmdj array truncated keeps json_valid true");
	mu_assert_notnull(strstr(resp, "\"data\":[1]"), "cmdj array truncated cleanly on element boundary");
	free(resp);

	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":410,\"method\":\"cmdj\",\"params\":{\"cmd\":\"echo {\\\"k\\\":\\\"12345678\\\"}\",\"max_bytes\":4}}", &should_exit);
	mu_assert_notnull(resp, "cmdj object truncated resp");
	mu_assert_notnull(strstr(resp, "\"truncated\":true"), "cmdj object truncated true");
	mu_assert_notnull(strstr(resp, "\"json_valid\":false"), "cmdj object truncated sets json_valid false");
	free(resp);

	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":42,\"method\":\"cmdj\",\"params\":\"echo '{'; echo '\\\"a\\\":1'; echo '}'\"}", &should_exit);
	mu_assert_notnull(resp, "cmdj multiline resp");
	mu_assert_notnull(strstr(resp, "\"json_valid\":true"), "multiline json valid");
	mu_assert_notnull(strstr(resp, "\"data\":{\"a\":1}"), "multiline json compacted");
	mu_assert_null(strchr(resp, '\n'), "compacted json has no raw newline");
	free(resp);

	// 3c. UTF-8 boundary-safe truncation (2-byte U+00E9 = 0xC3 0xA9 after "ab")
	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":43,\"method\":\"cmd\",\"params\":{\"cmd\":\"echo ab\xc3\xa9z\",\"max_bytes\":3}}", &should_exit);
	mu_assert_notnull(resp, "utf8 trunc resp");
	mu_assert_notnull(strstr(resp, "\"output\":\"ab\""), "utf8 truncated before split multibyte");
	mu_assert_notnull(strstr(resp, "\"truncated\":true"), "utf8 truncated true");
	free(resp);

	// 3d. Unsigned 64-bit id (> ST64_MAX), negative id, invalid non-scalar id, and cmd "q" exit
	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":18446744073709551615,\"method\":\"ping\"}", &should_exit);
	mu_assert_notnull(resp, "ut64 id resp");
	mu_assert_notnull(strstr(resp, "\"id\":18446744073709551615"), "ut64 id preserved");
	free(resp);

	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":-7,\"method\":\"ping\"}", &should_exit);
	mu_assert_notnull(resp, "negative id resp");
	mu_assert_notnull(strstr(resp, "\"id\":-7"), "negative id preserved");
	free(resp);

	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"ping\"}", &should_exit);
	mu_assert_notnull(resp, "object id rejected");
	mu_assert_notnull(strstr(resp, "-32600"), "object id invalid request");
	free(resp);

	should_exit = false;
	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":44,\"method\":\"cmd\",\"params\":\"q\"}", &should_exit);
	mu_assert_notnull(resp, "cmd q resp");
	mu_assert_true(should_exit, "cmd q sets should_exit");
	free(resp);

	// 4. JSON-RPC error codes (-32700, -32600, -32601, -32602) and notification (no id)
	resp = rz_core_rpc_dispatch(core, "{not valid json", NULL);
	mu_assert_notnull(resp, "parse error resp");
	mu_assert_notnull(strstr(resp, "-32700"), "parse error code");
	free(resp);

	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"} trailing", NULL);
	mu_assert_notnull(resp, "trailing request garbage parse error");
	mu_assert_notnull(strstr(resp, "-32700"), "trailing request garbage code");
	free(resp);

	resp = rz_core_rpc_dispatch(core, "[1,2,3]", NULL);
	mu_assert_notnull(resp, "invalid request resp");
	mu_assert_notnull(strstr(resp, "-32600"), "invalid request code");
	free(resp);

	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"unknown_op\"}", NULL);
	mu_assert_notnull(resp, "method not found resp");
	mu_assert_notnull(strstr(resp, "-32601"), "method not found code");
	free(resp);

	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"cmd\",\"params\":123}", NULL);
	mu_assert_notnull(resp, "invalid params resp");
	mu_assert_notnull(strstr(resp, "-32602"), "invalid params code");
	free(resp);

	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"method\":\"ping\"}", NULL);
	mu_assert_null(resp, "notification returns NULL");

	// 5. rz_core_rpc_loop with NDJSON, Content-Type-before-Content-Length framing, and quit
	FILE *fin = tmpfile();
	FILE *fout = tmpfile();
	mu_assert_notnull(fin, "tmpfile in");
	mu_assert_notnull(fout, "tmpfile out");
	const char *ndjson_req = "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"ping\"}\n";
	const char *framed_body = "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"quit\"}";
	fputs(ndjson_req, fin);
	fprintf(fin, "Content-Type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: %zu\r\n\r\n%s",
		strlen(framed_body), framed_body);
	rewind(fin);

	mu_assert_eq(rz_core_rpc_loop(core, fin, fout), 0, "rpc loop returns 0");
	rewind(fout);
	char outbuf[1024] = { 0 };
	size_t nread = fread(outbuf, 1, sizeof(outbuf) - 1, fout);
	mu_assert_true(nread > 0, "rpc loop wrote responses");
	mu_assert_notnull(strstr(outbuf, "\"id\":10"), "NDJSON ping response");
	mu_assert_notnull(strstr(outbuf, "Content-Length:"), "framed response header");
	mu_assert_notnull(strstr(outbuf, "\"id\":11"), "framed quit response");
	fclose(fin);
	fclose(fout);

	// 6. Malformed Content-Length returns non-zero error
	const char *bad_frames[] = {
		"Content-Length: -5\r\n\r\n{}",
		"Content-Length: 0\r\n\r\n",
		"Content-Length: abc\r\n\r\n{}",
		"Content-Type: application/json\r\n\r\n{}",
		"Content-Length: 100\r\n\r\nshort",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(bad_frames); i++) {
		fin = tmpfile();
		fout = tmpfile();
		mu_assert_notnull(fin, "bad tmpfile in");
		mu_assert_notnull(fout, "bad tmpfile out");
		fputs(bad_frames[i], fin);
		rewind(fin);
		mu_assert_neq(rz_core_rpc_loop(core, fin, fout), 0, bad_frames[i]);
		fclose(fin);
		fclose(fout);
	}

	// 7. batch execution (stop_on_error=false vs true, json=true, invalid params)
	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":70,\"method\":\"batch\",\"params\":{\"cmds\":[\"echo one\",\"zzz_bad_cmd\",\"echo three\"],\"stop_on_error\":true}}",
		&should_exit);
	mu_assert_notnull(resp, "batch stop_on_error resp");
	mu_assert_notnull(strstr(resp, "\"executed\":2"), "batch stopped after 2 cmds");
	mu_assert_notnull(strstr(resp, "\"stopped_on_error\":true"), "batch stopped_on_error true");
	mu_assert_null(strstr(resp, "three"), "third cmd skipped");
	free(resp);

	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":71,\"method\":\"batch\",\"params\":[\"echo alpha\",\"echo beta\"]}",
		&should_exit);
	mu_assert_notnull(resp, "batch array shorthand resp");
	mu_assert_true(rz_json_validate(resp), "batch array shorthand valid json");
	mu_assert_notnull(strstr(resp, "\"executed\":2"), "batch shorthand executed 2");
	mu_assert_notnull(strstr(resp, "\"stopped_on_error\":false"), "batch shorthand no error");
	free(resp);

	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":73,\"method\":\"batch\",\"params\":{\"cmds\":[\"omlj\",\"omlj\"],\"json\":true}}",
		&should_exit);
	mu_assert_notnull(resp, "batch json:true resp");
	mu_assert_true(rz_json_validate(resp), "batch json:true produces strictly valid RFC 8259 JSON");
	mu_assert_notnull(strstr(resp, "\"executed\":2"), "batch json:true executed 2");
	free(resp);

	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":72,\"method\":\"batch\",\"params\":{\"cmds\":[]}}",
		&should_exit);
	mu_assert_notnull(resp, "empty batch rejected");
	mu_assert_notnull(strstr(resp, "-32602"), "empty batch invalid params");
	free(resp);

	// 8. io.write + io.read binary round-trip with embedded NUL bytes (base64: AAEB/w== -> 00 01 01 ff)
	RzCoreFile *fh = rz_core_file_open(core, "malloc://64", RZ_PERM_RW, 0);
	mu_assert_notnull(fh, "malloc://64 opened");
	rz_core_bin_load(core, NULL, 0);

	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":80,\"method\":\"io.write\",\"params\":{\"addr\":\"0x10\",\"data_b64\":\"AAEB/w==\"}}",
		&should_exit);
	mu_assert_notnull(resp, "io.write resp");
	mu_assert_notnull(strstr(resp, "\"written\":true"), "io.write succeeded");
	mu_assert_notnull(strstr(resp, "\"size\":4"), "io.write wrote 4 bytes");
	free(resp);

	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":81,\"method\":\"io.read\",\"params\":{\"addr\":16,\"size\":4}}",
		&should_exit);
	mu_assert_notnull(resp, "io.read resp");
	mu_assert_notnull(strstr(resp, "\"mapped\":true"), "io.read mapped true");
	mu_assert_notnull(strstr(resp, "\"data_b64\":\"AAEB/w==\""), "io.read preserved NUL bytes");
	free(resp);

	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":82,\"method\":\"io.read\",\"params\":{\"addr\":0,\"size\":0}}",
		&should_exit);
	mu_assert_notnull(resp, "io.read zero size rejected");
	mu_assert_notnull(strstr(resp, "-32602"), "io.read zero size invalid params");
	free(resp);

	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":83,\"method\":\"io.write\",\"params\":{\"addr\":0,\"data_b64\":\"@@@invalid@@@\"}}",
		&should_exit);
	mu_assert_notnull(resp, "io.write bad base64 rejected");
	mu_assert_notnull(strstr(resp, "-32602"), "io.write bad base64 invalid params");
	free(resp);

	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":84,\"method\":\"io.write\",\"params\":{\"addr\":0,\"data_b64\":\"AA=A\"}}",
		&should_exit);
	mu_assert_notnull(resp, "io.write mid-padding base64 rejected");
	mu_assert_notnull(strstr(resp, "-32602"), "io.write mid-padding base64 invalid params");
	free(resp);

	// Content-Length frame containing embedded NUL must be rejected as framing error
	FILE *nul_in = tmpfile();
	FILE *nul_out = tmpfile();
	mu_assert_notnull(nul_in, "nul tmpfile in");
	mu_assert_notnull(nul_out, "nul tmpfile out");
	const char nul_frame[] = "Content-Length: 45\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"ping\"}\0BAD";
	fwrite(nul_frame, 1, sizeof(nul_frame) - 1, nul_in);
	rewind(nul_in);
	mu_assert_eq(rz_core_rpc_loop(core, nul_in, nul_out), 1, "embedded NUL frame rejected");
	fclose(nul_in);
	fclose(nul_out);

	// Agentic RPC integration: ping reports shell_enabled/headless/maxbuf + timeout/diagnostics/suggestions,
	// and cmd with diagnostics:true returns structured diagnostics and command suggestion.
	resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":95,\"method\":\"ping\"}", &should_exit);
	mu_assert_notnull(resp, "ping resp");
	mu_assert_notnull(strstr(resp, "\"shell_enabled\":"), "ping has shell_enabled");
	mu_assert_notnull(strstr(resp, "\"headless\":"), "ping has headless");
	mu_assert_notnull(strstr(resp, "\"maxbuf\":"), "ping has maxbuf");
	mu_assert_notnull(strstr(resp, "\"timeout\""), "ping advertises timeout");
	mu_assert_notnull(strstr(resp, "\"diagnostics\""), "ping advertises diagnostics");
	mu_assert_notnull(strstr(resp, "\"suggestions\""), "ping advertises suggestions");
	free(resp);

	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":96,\"method\":\"cmd\",\"params\":{\"cmd\":\"agfj\",\"diagnostics\":true,\"timeout\":5000}}",
		&should_exit);
	mu_assert_notnull(resp, "diag cmd resp");
	mu_assert_notnull(strstr(resp, "\"timed_out\":false"), "diag cmd timed_out false");
	mu_assert_notnull(strstr(resp, "\"diagnostics\":["), "diag cmd returns diagnostics");
	mu_assert_notnull(strstr(resp, "\"suggestion\":{"), "diag cmd returns suggestion");
	free(resp);

	rz_core_free(core);
	mu_end;
}

static bool test_core_rpc_pagination_and_streaming(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://4096", RZ_PERM_RW, 0);
	mu_assert_notnull(cf, "open malloc://4096");
	rz_core_bin_load(core, NULL, UT64_MAX);
	rz_config_set_i(core->config, "scr.color", COLOR_MODE_DISABLED);

	for (int i = 0; i < 60; i++) {
		char name[32];
		snprintf(name, sizeof(name), "rpc_item_%02d", i);
		rz_flag_set(core->flags, name, (ut64)(i * 16), 8);
	}

	bool should_exit = false;

	char *resp = rz_core_rpc_dispatch(core, "{\"jsonrpc\":\"2.0\",\"id\":200,\"method\":\"ping\"}", &should_exit);
	mu_assert_notnull(resp, "ping resp");
	mu_assert_notnull(strstr(resp, "\"cmdj.paginate\""), "ping advertises cmdj.paginate");
	mu_assert_notnull(strstr(resp, "\"stream\""), "ping advertises stream");
	free(resp);

	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":201,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"offset\":5,\"limit\":3,\"fields\":[\"name\",\"offset\"]}}",
		&should_exit);
	mu_assert_notnull(resp, "cmdj paginated resp");
	mu_assert_true(rz_json_validate(resp), "paginated cmdj response is valid JSON");
	mu_assert_notnull(strstr(resp, "\"json_valid\":true"), "paginated cmdj json_valid:true");
	mu_assert_notnull(strstr(resp, "\"truncated\":true"), "paginated cmdj truncated:true");
	mu_assert_notnull(strstr(resp, "\"total_bytes\":"), "paginated cmdj includes total_bytes");
	mu_assert_notnull(strstr(resp, "\"returned\":3"), "paginated cmdj returned:3");
	mu_assert_notnull(strstr(resp, "\"has_more\":true"), "paginated cmdj has_more:true");
	mu_assert_notnull(strstr(resp, "\"next_offset\":8"), "paginated cmdj next_offset:8");
	mu_assert_null(strstr(resp, "\"size\":"), "fields projection excludes unrequested size key");
	free(resp);

	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":202,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"max_bytes\":256}}",
		&should_exit);
	mu_assert_notnull(resp, "cmdj max_bytes resp");
	mu_assert_true(rz_json_validate(resp), "max_bytes cmdj response is valid JSON");
	mu_assert_notnull(strstr(resp, "\"json_valid\":true"), "max_bytes cmdj preserves json_valid:true");
	mu_assert_notnull(strstr(resp, "\"truncated\":true"), "max_bytes cmdj sets truncated:true");
	mu_assert_notnull(strstr(resp, "\"has_more\":true"), "max_bytes cmdj sets page.has_more:true");
	free(resp);

	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":203,\"method\":\"cmdj\",\"params\":{\"cmd\":\"ij\",\"fields\":[\"core\"]}}",
		&should_exit);
	mu_assert_notnull(resp, "cmdj object projection resp");
	mu_assert_true(rz_json_validate(resp), "object projection is valid JSON");
	mu_assert_notnull(strstr(resp, "\"json_valid\":true"), "object projection json_valid:true");
	mu_assert_notnull(strstr(resp, "\"core\":{"), "object projection keeps requested core key");
	free(resp);

	FILE *in = tmpfile();
	FILE *out = tmpfile();
	mu_assert_notnull(in, "tmpfile in");
	mu_assert_notnull(out, "tmpfile out");
	const char *req_arr =
		"{\"jsonrpc\":\"2.0\",\"id\":301,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"fields\":[\"name\",\"offset\"],\"stream\":true,\"chunk_bytes\":1024}}\n"
		"{\"jsonrpc\":\"2.0\",\"id\":302,\"method\":\"cmd\",\"params\":{\"cmd\":\"fl\",\"stream\":true,\"chunk_bytes\":1024}}\n"
		"{\"jsonrpc\":\"2.0\",\"id\":303,\"method\":\"quit\"}\n";
	fwrite(req_arr, 1, strlen(req_arr), in);
	rewind(in);

	int loop_rc = rz_core_rpc_loop(core, in, out);
	mu_assert_eq(loop_rc, 0, "rpc_loop streaming exit 0");

	fflush(out);
	long out_sz = ftell(out);
	mu_assert_true(out_sz > 0, "rpc_loop streaming produced output");
	rewind(out);
	char *buf = calloc(1, (size_t)out_sz + 1);
	mu_assert_notnull(buf, "alloc out buf");
	size_t nread = fread(buf, 1, (size_t)out_sz, out);
	buf[nread] = '\0';
	fclose(in);
	fclose(out);

	int arr_chunks = 0;
	int txt_chunks = 0;
	bool saw_301 = false;
	bool saw_302 = false;
	char *line = buf;
	while (line && *line) {
		char *nl = strchr(line, '\n');
		if (nl) {
			*nl = '\0';
		}
		if (*line) {
			mu_assert_true(rz_json_validate(line), "each streamed NDJSON line is valid JSON");
			if (strstr(line, "\"method\":\"rizin.chunk\"") && strstr(line, "\"request_id\":301")) {
				arr_chunks++;
			} else if (strstr(line, "\"method\":\"rizin.chunk\"") && strstr(line, "\"request_id\":302")) {
				txt_chunks++;
			} else if (strstr(line, "\"id\":301")) {
				saw_301 = true;
				mu_assert_notnull(strstr(line, "\"streamed\":true"), "301 final marks streamed:true");
				mu_assert_notnull(strstr(line, "\"json_valid\":true"), "301 final marks json_valid:true");
				mu_assert_notnull(strstr(line, "\"data\":[]"), "301 final keeps data:[]");
			} else if (strstr(line, "\"id\":302")) {
				saw_302 = true;
				mu_assert_notnull(strstr(line, "\"streamed\":true"), "302 final marks streamed:true");
				mu_assert_notnull(strstr(line, "\"output\":\"\""), "302 final keeps output empty");
			}
		}
		line = nl ? nl + 1 : NULL;
	}
	mu_assert_true(arr_chunks >= 2, "cmdj flj streamed into >= 2 chunks at 1024 bytes");
	mu_assert_true(txt_chunks >= 2, "cmd fl streamed into >= 2 chunks at 1024 bytes");
	mu_assert_true(saw_301, "saw final response for 301");
	mu_assert_true(saw_302, "saw final response for 302");
	free(buf);

	// 6. Edge cases: offset >= total, max_bytes < 1 element, duplicate fields dedup, invalid params (-32602)
	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":204,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"offset\":9999,\"limit\":5}}",
		&should_exit);
	mu_assert_notnull(resp, "offset>=total resp");
	mu_assert_true(rz_json_validate(resp), "offset>=total valid json");
	mu_assert_notnull(strstr(resp, "\"returned\":0"), "offset>=total returned 0");
	mu_assert_notnull(strstr(resp, "\"has_more\":false"), "offset>=total has_more false");
	mu_assert_notnull(strstr(resp, "\"data\":[]"), "offset>=total empty array");
	free(resp);

	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":205,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"max_bytes\":8}}",
		&should_exit);
	mu_assert_notnull(resp, "tiny max_bytes resp");
	mu_assert_true(rz_json_validate(resp), "tiny max_bytes valid json");
	mu_assert_notnull(strstr(resp, "\"json_valid\":true"), "tiny max_bytes keeps json_valid true");
	mu_assert_notnull(strstr(resp, "\"returned\":0"), "tiny max_bytes returned 0");
	mu_assert_notnull(strstr(resp, "\"has_more\":true"), "tiny max_bytes has_more true");
	mu_assert_notnull(strstr(resp, "\"data\":[]"), "tiny max_bytes empty array");
	free(resp);

	resp = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":206,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"limit\":1,\"fields\":[\"name\",\"name\"]}}",
		&should_exit);
	mu_assert_notnull(resp, "dup fields resp");
	mu_assert_true(rz_json_validate(resp), "dup fields valid json");
	const char *first_name = strstr(resp, "\"name\":");
	mu_assert_notnull(first_name, "dup fields has name key");
	mu_assert_null(strstr(first_name + 7, "\"name\":"), "dup fields deduplicated");
	free(resp);

	const char *bad_param_reqs[] = {
		"{\"jsonrpc\":\"2.0\",\"id\":210,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"offset\":-1}}",
		"{\"jsonrpc\":\"2.0\",\"id\":211,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"limit\":-5}}",
		"{\"jsonrpc\":\"2.0\",\"id\":212,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"fields\":\"name\"}}",
		"{\"jsonrpc\":\"2.0\",\"id\":213,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"stream\":123}}",
		"{\"jsonrpc\":\"2.0\",\"id\":214,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"chunk_bytes\":0}}",
		"{\"jsonrpc\":\"2.0\",\"id\":215,\"method\":\"cmd\",\"params\":{\"cmd\":\"fl\",\"max_bytes\":-4}}",
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(bad_param_reqs); i++) {
		resp = rz_core_rpc_dispatch(core, bad_param_reqs[i], &should_exit);
		mu_assert_notnull(resp, bad_param_reqs[i]);
		mu_assert_notnull(strstr(resp, "-32602"), bad_param_reqs[i]);
		free(resp);
	}

	// 7. Content-Length framed streaming + empty streamed array (chunks: 0, data: [])
	in = tmpfile();
	out = tmpfile();
	mu_assert_notnull(in, "framed tmpfile in");
	mu_assert_notnull(out, "framed tmpfile out");
	const char *f_req1 = "{\"jsonrpc\":\"2.0\",\"id\":401,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"fields\":[\"name\"],\"stream\":true,\"chunk_bytes\":1024}}";
	const char *f_req2 = "{\"jsonrpc\":\"2.0\",\"id\":402,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"offset\":9999,\"stream\":true}}";
	const char *f_req3 = "{\"jsonrpc\":\"2.0\",\"id\":403,\"method\":\"quit\"}";
	fprintf(in, "Content-Length: %zu\r\n\r\n%s", strlen(f_req1), f_req1);
	fprintf(in, "Content-Length: %zu\r\n\r\n%s", strlen(f_req2), f_req2);
	fprintf(in, "Content-Length: %zu\r\n\r\n%s", strlen(f_req3), f_req3);
	rewind(in);

	mu_assert_eq(rz_core_rpc_loop(core, in, out), 0, "framed streaming loop exit 0");
	fflush(out);
	out_sz = ftell(out);
	mu_assert_true(out_sz > 0, "framed streaming produced output");
	rewind(out);
	buf = calloc(1, (size_t)out_sz + 1);
	mu_assert_notnull(buf, "alloc framed out buf");
	nread = fread(buf, 1, (size_t)out_sz, out);
	buf[nread] = '\0';
	fclose(in);
	fclose(out);
	mu_assert_notnull(strstr(buf, "Content-Length:"), "framed streaming uses Content-Length headers");
	mu_assert_notnull(strstr(buf, "\"method\":\"rizin.chunk\""), "framed streaming emits rizin.chunk");
	mu_assert_notnull(strstr(buf, "\"id\":402"), "empty streamed array final response present");
	mu_assert_notnull(strstr(buf, "\"chunks\":0"), "empty streamed array emits 0 chunks");

	free(buf);

	// limit: 0 must return 0 items (total-count probe) rather than all items
	char *lim0 = rz_core_rpc_dispatch(core,
		"{\"jsonrpc\":\"2.0\",\"id\":404,\"method\":\"cmdj\",\"params\":{\"cmd\":\"flj\",\"limit\":0}}",
		&should_exit);
	mu_assert_notnull(lim0, "limit 0 resp");
	mu_assert_notnull(strstr(lim0, "\"returned\":0"), "limit 0 returned 0");
	mu_assert_notnull(strstr(lim0, "\"has_more\":true"), "limit 0 has_more true");
	mu_assert_notnull(strstr(lim0, "\"data\":[]"), "limit 0 empty data array");
	free(lim0);

	rz_core_free(core);
	mu_end;
}

static bool test_core_print_hexdump_byline_edges(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	RzCoreFile *cf = rz_core_file_open(core, "malloc://16", RZ_PERM_RW, 0);
	mu_assert_notnull(cf, "open malloc://16");

	// Unmapped read with io.ff=false must be zero-initialized rather than reading uninitialized heap.
	rz_config_set_b(core->config, "io.ff", false);
	char *h = rz_core_print_hexdump_byline_str(core, true, 0x100000, 4, 2);
	mu_assert_streq_free(h, "0x00100000 0x0000\n0x00100002 0x0000\n", "pxH io.ff=false zeroed");
	char *w = rz_core_print_hexdump_byline_str(core, true, 0x100000, 8, 4);
	mu_assert_streq_free(w, "0x00100000 0x00000000\n0x00100004 0x00000000\n", "pxW io.ff=false zeroed");

	// INT_MIN negative length must fail cleanly without signed-overflow UB in len_fixup().
	const ut32 saved_max = core->blocksize_max;
	core->blocksize_max = 8;
	char *neg = rz_core_print_hexdump_byline_str(core, true, 0x100010, INT_MIN, 4);
	core->blocksize_max = saved_max;
	mu_assert_null(neg, "INT_MIN exceeds blocksize_max cleanly");

	rz_core_free(core);
	mu_end;
}

static bool test_function_vars_json(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	mu_assert_true(rz_analysis_cc_set(core->analysis, "rax example_cc(rdi, rsi)"), "calling convention");

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "example", 256, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "function");
	mu_assert_true(rz_analysis_function_set_cc(core->analysis, fcn, "example_cc"), "function cc");
	rz_core_seek(core, 256, true);

	RzCmdStatus status = RZ_CMD_STATUS_INVALID;
	char *out = rz_core_cmd_str_status(core, "afvlj", &status);
	mu_assert_eq(status, RZ_CMD_STATUS_OK, "empty function afvlj status");
	mu_assert_streq_free(out, "{}\n", "empty function afvlj output");

	mu_assert_eq(rz_core_cmd0_rzshell(core, "td \"struct Point { int x; };\""), RZ_CMD_STATUS_OK, "define type");
	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	RzType *type = rz_type_parse_string_single(typedb->parser, "struct Point", NULL);
	mu_assert_notnull(type, "variable type");

	RzAnalysisVarStorage stack_stor;
	rz_analysis_var_storage_init_stack(&stack_stor, -8);
	mu_assert_notnull(rz_analysis_function_set_var(fcn, &stack_stor, type, 0, "local_pt"), "stack var");

	RzAnalysisVarStorage reg_stor;
	rz_analysis_var_storage_init_reg(&reg_stor, "rdi");
	mu_assert_notnull(rz_analysis_function_set_var(fcn, &reg_stor, type, 0, "arg_pt"), "reg var");
	rz_type_free(type);

	out = rz_core_cmd_str_status(core, "afvlj", &status);
	mu_assert_eq(status, RZ_CMD_STATUS_OK, "populated function afvlj status");
	mu_assert_streq_free(out,
		"{\"stack\":[{\"name\":\"local_pt\",\"arg\":false,\"type\":\"struct Point\",\"storage\":{\"type\":\"stack\",\"stack\":-8}}],"
		"\"reg\":[{\"name\":\"arg_pt\",\"arg\":true,\"type\":\"struct Point\",\"storage\":{\"type\":\"reg\",\"reg\":\"rdi\"}}]}\n",
		"populated function afvlj output");

	rz_core_free(core);
	mu_end;
}

int all_tests() {
	mu_run_test(test_visual_function_preview);
	mu_run_test(test_visual_preview_cache);
	mu_run_test(test_visual_graph_previews);
	mu_run_test(test_type_command_colors);
	mu_run_test(test_arg_cmd);
	mu_run_test(test_arg_cmd_last);
	mu_run_test(test_arg_cmd_last_with_at);
	mu_run_test(test_arg_cmd_last_opt);
	mu_run_test(test_last_cmd_status);
	mu_run_test(test_cmd_str_status);
	mu_run_test(test_class_vtable_lookup);
	mu_run_test(test_last_cmd_status_verbose_json);
	mu_run_test(test_disasm_until_ret_json);
	mu_run_test(test_class_disassembly_json);
	mu_run_test(test_hist_push);
	mu_run_test(test_hist_push_seq);
	mu_run_test(test_hist_push_load);
	mu_run_test(test_type_and_signature_cmd_status);
	mu_run_test(test_il_step_max_and_status);
	mu_run_test(test_project_save_error_status);
	mu_run_test(test_bin_prefix_auto_and_ownership);
	mu_run_test(test_reopen_core_ooc);
	mu_run_test(test_serialize_core_config_exclude_load);
	mu_run_test(test_rz_color_env);
	mu_run_test(test_tsparser_reuse_and_nested_reentrancy);
	mu_run_test(test_analysis_in_noncode);
	mu_run_test(test_callgraph_shortest_path);
	mu_run_test(test_function_summary_cmd);
	mu_run_test(test_stack_strings_x86_64_and_wide);
	mu_run_test(test_stack_strings_x86_32_push);
	mu_run_test(test_stack_strings_simd_and_inplace_xor);
	mu_run_test(test_pdfj_discontinuous_and_bb_middle_restore);
	mu_run_test(test_struct_infer_and_interproc_tp);
	mu_run_test(test_disasm_str_comment_clamp_and_utf8_truncation);
	mu_run_test(test_core_rpc_dispatch_and_framing);
	mu_run_test(test_core_rpc_pagination_and_streaming);
	mu_run_test(test_com_guid_lookup_and_scan);
	mu_run_test(test_com_interface_vtables_and_vcalls);
	mu_run_test(test_com_interface_edge_cases);
	mu_run_test(test_cmd_timeout);
	mu_run_test(test_cfg_no_shell);
	mu_run_test(test_core_obf_opaque_and_fold);
	mu_run_test(test_core_obf_raw_scan_and_patch);
	mu_run_test(test_stack_strings_arm64_three_op);
	mu_run_test(test_struct_infer_call_clobber_and_overflow);
	mu_run_test(test_core_print_hexdump_byline_edges);
	mu_run_test(test_function_vars_json);
	return tests_passed != tests_run;
}

mu_main(all_tests)
