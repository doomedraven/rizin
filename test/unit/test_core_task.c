// SPDX-FileCopyrightText: 2020 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#if __UNIX__
#include <signal.h>
#endif
#include "minunit.h"

static void *my_function(RzCore *core, void *user) {
	size_t val = (size_t)user;
	int i;
	for (i = 0; i < 5; i++) {
		rz_cons_printf(core->cons, "%u, %d\n", (unsigned int)val, i);
		rz_core_task_yield(&core->tasks);
	}
	return rz_cons_get_buffer_dup(core->cons);
}

static bool test_core_task(void) {
	RzCore *core = rz_core_new();
	rz_config_set_i(core->config, "scr.interactive", 0);
	rz_core_task_sync_begin(&core->tasks);

	rz_cons_push(core->cons);

	RzCoreTask *a = rz_core_cmd_task_new(core, "echo hello; echo world; echo from; echo a; echo task", NULL, NULL);
	rz_core_task_enqueue(&core->tasks, a);

	RzCoreTask *b = rz_core_function_task_new(core, my_function, (void *)(size_t)1337);
	rz_core_task_enqueue(&core->tasks, b);

	rz_cons_printf(core->cons, "Hello\n");
	rz_cons_printf(core->cons, "this\n");
	rz_cons_printf(core->cons, "is\n");
	rz_cons_printf(core->cons, "the\n");
	rz_cons_printf(core->cons, "main\n");
	rz_cons_printf(core->cons, "task!\n");

	rz_core_task_join(&core->tasks, rz_core_task_self(&core->tasks), a->id);
	rz_core_task_join(&core->tasks, rz_core_task_self(&core->tasks), b->id);

	void *fcn_result = rz_core_function_task_get_result(a);
	mu_assert_null(fcn_result, "fcn result");
	const char *cmd_result = rz_core_cmd_task_get_result(a);
	mu_assert_streq(cmd_result, "hello\nworld\nfrom\na\ntask\n", "cmd result");

	fcn_result = rz_core_function_task_get_result(b);
	mu_assert_streq((const char *)fcn_result, "1337, 0\n1337, 1\n1337, 2\n1337, 3\n1337, 4\n", "fcn result");
	free(fcn_result);
	cmd_result = rz_core_cmd_task_get_result(b);
	mu_assert_null(cmd_result, "cmd result");

	rz_core_task_del(&core->tasks, a->id);
	rz_core_task_del(&core->tasks, b->id);

	mu_assert_streq(rz_cons_get_buffer(core->cons), "Hello\nthis\nis\nthe\nmain\ntask!\n", "main buffer");

	rz_cons_pop(core->cons);

	rz_core_task_sync_end(&core->tasks);
	rz_core_free(core);
	mu_end;
}

static void finished_cb(const char *res, void *user) {
	*(char **)user = strdup(res);
}

static bool test_core_task_finished_cb(void) {
	RzCore *core = rz_core_new();
	rz_config_set_i(core->config, "scr.interactive", 0);
	rz_core_task_sync_begin(&core->tasks);

	char *res_indir = NULL; // finished_cb puts the result in here too
	RzCoreTask *a = rz_core_cmd_task_new(core, "echo amor; echo vincit; echo omnia", finished_cb, &res_indir);
	rz_core_task_enqueue(&core->tasks, a);

	RzCoreTaskJoinErr join_err = rz_core_task_join(&core->tasks, rz_core_task_self(&core->tasks), a->id);
	mu_assert_eq(join_err, RZ_CORE_TASK_JOIN_ERR_SUCCESS, "task joined");

	const char *cmd_result = rz_core_cmd_task_get_result(a);
	mu_assert_streq(cmd_result, "amor\nvincit\nomnia\n", "cmd result");
	mu_assert_streq(res_indir, "amor\nvincit\nomnia\n", "cmd result");
	free(res_indir);

	rz_core_task_del(&core->tasks, a->id);

	rz_core_task_sync_end(&core->tasks);
	rz_core_free(core);
	mu_end;
}

typedef struct sleep_test_state_t {
	int active_tasks;
	int max_active_tasks;
	int completed_tasks;
	int oneshot_calls;
} SleepTestState;

static void sleep_test_oneshot(void *user) {
	SleepTestState *st = (SleepTestState *)user;
	st->oneshot_calls++;
}

typedef struct oneshot_reentrant_ctx_t {
	RzCore *core;
	int calls;
} OneshotReentrantCtx;

static void oneshot_reentrant_cb(void *user) {
	OneshotReentrantCtx *ctx = (OneshotReentrantCtx *)user;
	ctx->calls++;
	void *bed = rz_interrupt_sleep_begin(ctx->core->intr);
	rz_core_task_yield(&ctx->core->tasks);
	rz_interrupt_sleep_end(ctx->core->intr, bed);
}

static void *sleep_worker_fn(RzCore *core, void *user) {
	SleepTestState *st = (SleepTestState *)user;
	for (int i = 0; i < 16; i++) {
		st->active_tasks++;
		if (st->active_tasks > st->max_active_tasks) {
			st->max_active_tasks = st->active_tasks;
		}
		st->active_tasks--;
		rz_core_task_yield(&core->tasks);
	}
	st->completed_tasks++;
	return NULL;
}

static bool test_core_task_sleep_single_and_transitions(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	rz_config_set_i(core->config, "scr.interactive", 0);
	rz_core_task_sync_begin(&core->tasks);

	RzCoreTask *main_task = core->tasks.main_task;
	SleepTestState st = { 0 };

	// Phase 1: single-task sleep/wakeup path with 0 background tasks
	mu_assert_eq(rz_core_task_running_tasks_count(&core->tasks), 0, "no bg tasks initially");
	mu_assert_eq(core->tasks.tasks_running, 1, "main task running");
	mu_assert_ptreq(rz_core_task_self(&core->tasks), main_task, "self is main task");

	for (int i = 0; i < 100; i++) {
		void *bed = rz_interrupt_sleep_begin(core->intr);
		mu_assert_ptreq(bed, main_task, "bed is main task");
		mu_assert_eq(core->tasks.tasks_running, 0, "tasks_running == 0 while sleeping");
		mu_assert_eq(main_task->state, RZ_CORE_TASK_STATE_SLEEPING, "main task sleeping");
		if (i == 50) {
			// Oneshots enqueued while sleeping with 0 tasks running must run immediately
			// (required by terminal resize handling in rz_cons_readchar).
			rz_core_task_enqueue_oneshot(&core->tasks, sleep_test_oneshot, &st);
			mu_assert_eq(st.oneshot_calls, 1, "oneshot ran immediately while sleeping");
		}
		rz_interrupt_sleep_end(core->intr, bed);
		mu_assert_eq(core->tasks.tasks_running, 1, "tasks_running == 1 after wakeup");
		mu_assert_eq(main_task->state, RZ_CORE_TASK_STATE_RUNNING, "main task running after wakeup");
		mu_assert_ptreq(rz_core_task_self(&core->tasks), main_task, "self restored to main task");
	}

	// Phase 2: transition 0 -> 1+ background tasks (transient and non-transient)
	RzCoreTask *t1 = rz_core_function_task_new(core, sleep_worker_fn, &st);
	RzCoreTask *t2 = rz_core_function_task_new(core, sleep_worker_fn, &st);
	mu_assert_notnull(t1, "t1");
	mu_assert_notnull(t2, "t2");
	t2->transient = true;
	int t1_id = t1->id;
	int t2_id = t2->id;
	rz_core_task_enqueue(&core->tasks, t1);
	rz_core_task_enqueue(&core->tasks, t2);
	t1 = NULL;
	t2 = NULL;

	for (int i = 0; i < 64; i++) {
		st.active_tasks++;
		if (st.active_tasks > st.max_active_tasks) {
			st.max_active_tasks = st.active_tasks;
		}
		st.active_tasks--;
		if (i == 10) {
			rz_core_task_enqueue_oneshot(&core->tasks, sleep_test_oneshot, &st);
		}
		void *bed = rz_interrupt_sleep_begin(core->intr);
		rz_sys_usleep(100);
		rz_interrupt_sleep_end(core->intr, bed);
	}

	mu_assert_eq(rz_core_task_join(&core->tasks, main_task, t1_id), RZ_CORE_TASK_JOIN_ERR_SUCCESS, "join t1");
	// t2 is transient and may already be cleaned up after completion; join remaining tasks cleanly.
	RzCoreTaskJoinErr t2_err = rz_core_task_join(&core->tasks, main_task, t2_id);
	mu_assert_true(t2_err == RZ_CORE_TASK_JOIN_ERR_SUCCESS || t2_err == RZ_CORE_TASK_JOIN_ERR_NO_TASK, "join t2");
	mu_assert_eq(st.completed_tasks, 2, "both background workers completed");
	mu_assert_eq(st.max_active_tasks, 1, "cooperative mutual exclusion maintained");
	mu_assert_eq(st.oneshot_calls, 2, "queued oneshot ran during schedule");

	rz_core_task_del(&core->tasks, t1_id);
	// Run a sleep cycle so any done transient task is swept by cleanup_transient().
	void *bed = rz_interrupt_sleep_begin(core->intr);
	rz_interrupt_sleep_end(core->intr, bed);

	// Phase 3: transition 1+ -> 0 background tasks and re-verify single-task path
	mu_assert_eq(rz_core_task_running_tasks_count(&core->tasks), 0, "0 running bg tasks");
	mu_assert_eq(rz_list_length(core->tasks.tasks), 1, "only main task remains");

	for (int i = 0; i < 100; i++) {
		void *b = rz_interrupt_sleep_begin(core->intr);
		mu_assert_eq(core->tasks.tasks_running, 0, "tasks_running == 0 post-cleanup");
		rz_interrupt_sleep_end(core->intr, b);
		mu_assert_eq(core->tasks.tasks_running, 1, "tasks_running == 1 post-cleanup");
		rz_core_task_yield(&core->tasks);
	}

	rz_core_task_enqueue_oneshot(&core->tasks, sleep_test_oneshot, &st);
	mu_assert_eq(st.oneshot_calls, 2, "oneshot queued while main is running");
	rz_core_task_yield(&core->tasks);
	mu_assert_eq(st.oneshot_calls, 3, "queued oneshot drained on yield");

	rz_core_task_sync_end(&core->tasks);
	rz_core_free(core);
	mu_end;
}

static bool test_core_task_oneshot_reentrant_sleep(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	rz_config_set_i(core->config, "scr.interactive", 0);
	rz_core_task_sync_begin(&core->tasks);

	OneshotReentrantCtx ctx = { .core = core, .calls = 0 };

	// Case 1: oneshot executed immediately while sleeping (tasks_running == 0)
	void *bed = rz_interrupt_sleep_begin(core->intr);
	mu_assert_eq(core->tasks.tasks_running, 0, "sleeping before oneshot");
	rz_core_task_enqueue_oneshot(&core->tasks, oneshot_reentrant_cb, &ctx);
	mu_assert_eq(ctx.calls, 1, "immediate oneshot called");
	mu_assert_eq(core->tasks.tasks_running, 0, "tasks_running unchanged after reentrant sleep in oneshot");
	rz_interrupt_sleep_end(core->intr, bed);
	mu_assert_eq(core->tasks.tasks_running, 1, "main task awake");

	// Case 2: oneshot queued while running and drained inside rz_core_task_sleep_begin
	rz_core_task_enqueue_oneshot(&core->tasks, oneshot_reentrant_cb, &ctx);
	mu_assert_eq(ctx.calls, 1, "queued oneshot deferred while running");
	bed = rz_interrupt_sleep_begin(core->intr);
	mu_assert_eq(ctx.calls, 2, "queued oneshot ran during sleep_begin");
	mu_assert_eq(core->tasks.tasks_running, 0, "tasks_running == 0 after drained oneshot");
	rz_interrupt_sleep_end(core->intr, bed);
	mu_assert_eq(core->tasks.tasks_running, 1, "tasks_running == 1 after final wakeup");

	rz_core_task_sync_end(&core->tasks);
	rz_core_free(core);
	mu_end;
}

static bool test_core_task_sleep_concurrent_and_signals(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	rz_config_set_i(core->config, "scr.interactive", 0);
	rz_core_task_sync_begin(&core->tasks);

	SleepTestState st = { 0 };
	int ids[4];
	for (int i = 0; i < 4; i++) {
		RzCoreTask *t = rz_core_function_task_new(core, sleep_worker_fn, &st);
		mu_assert_notnull(t, "worker task");
		ids[i] = t->id;
		rz_core_task_enqueue(&core->tasks, t);
	}

	rz_interrupt_set_hook_signals(core->intr, true);
	rz_interrupt_break_push(core->intr, NULL, NULL);

	for (int i = 0; i < 32; i++) {
#if __UNIX__
		if (i % 4 == 0) {
			raise(SIGWINCH);
		}
#endif
		if (i == 16) {
			rz_interrupt_raise_sigint();
		}
		void *bed = rz_interrupt_sleep_begin(core->intr);
		rz_interrupt_sleep_end(core->intr, bed);
		rz_core_task_yield(&core->tasks);
	}

	mu_assert_true(rz_interrupt_is_breaked(core->intr), "SIGINT observed without blocking task lock");
	rz_interrupt_break_pop(core->intr);
	rz_interrupt_set_hook_signals(core->intr, false);

	for (int i = 0; i < 4; i++) {
		mu_assert_eq(rz_core_task_join(&core->tasks, core->tasks.main_task, ids[i]),
			RZ_CORE_TASK_JOIN_ERR_SUCCESS, "join stress worker");
		rz_core_task_del(&core->tasks, ids[i]);
	}
	mu_assert_eq(st.completed_tasks, 4, "all stress workers completed");
	mu_assert_eq(st.max_active_tasks, 1, "no concurrent task overlap under signals");

	rz_core_task_sync_end(&core->tasks);
	rz_core_free(core);
	mu_end;
}

// This test is best served with helgrind
static int all_tests(void) {
	mu_run_test(test_core_task);
	mu_run_test(test_core_task_finished_cb);
	mu_run_test(test_core_task_sleep_single_and_transitions);
	mu_run_test(test_core_task_oneshot_reentrant_sleep);
	mu_run_test(test_core_task_sleep_concurrent_and_signals);
	return tests_passed != tests_run;
}

mu_main(all_tests)
