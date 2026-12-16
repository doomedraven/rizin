// SPDX-FileCopyrightText: 2022 Florian Märkl <info@florianmaerkl.de>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_util.h>
#include <rz_socket.h>
#include "minunit.h"

static void *ping_back_th(void *user) {
	rz_sys_usleep(10000);
	RzSocket *sock = rz_socket_new(false);
	if (!sock) {
		eprintf("ping back: !sock\n");
		return NULL;
	}
	sock->local = true;
	rz_sys_usleep(10000);
	bool succ = rz_socket_connect_tcp(sock, "127.0.0.1", user, 1);
	if (!succ) {
		eprintf("ping back: connect failed\n");
		return NULL;
	}
	rz_sys_usleep(10000);
	char *data = "hello";
	int r = rz_socket_write(sock, data, strlen(data));
	if (r != strlen(data)) {
		eprintf("ping back: write failed\n");
		return NULL;
	}
	rz_sys_usleep(10000);
	rz_socket_close(sock);
	rz_socket_free(sock);
	return (void *)(size_t)1;
}

bool test_socket_tcp() {
	char *port = "42587"; // arbitrary

	RzSocket *sock = rz_socket_new(false);
	sock->local = true;
	mu_assert_notnull(sock, "rz_socket_new()");
	bool succ = rz_socket_listen(sock, port, NULL);
	mu_assert_true(succ, "rz_socket_listen()");

	RzThread *th = rz_th_new(ping_back_th, port);

	RzSocket *ch = rz_socket_accept(sock);
	mu_assert_notnull(ch, "accept");
	char buf[6] = { 0 };
	int r = rz_socket_read_block(ch, (ut8 *)buf, sizeof(buf));
	mu_assert_eq(r, sizeof(buf) - 1, "read");
	mu_assert_streq(buf, "hello", "read contents");
	rz_socket_close(ch);
	rz_socket_free(ch);

	rz_socket_close(sock);
	rz_socket_free(sock);

	rz_th_wait(th);
	mu_assert_notnull(rz_th_get_retv(th), "ping back");
	rz_th_free(th);
	mu_end;
}

bool test_stop_pipe_nostop() {
	char *port = "42588"; // arbitrary

	RzStopPipe *sp = rz_stop_pipe_new();
	mu_assert_notnull(sp, "rz_stop_pipe_new()");

	RzSocket *sock = rz_socket_new(false);
	sock->local = true;
	mu_assert_notnull(sock, "rz_socket_new()");
	bool succ = rz_socket_listen(sock, port, NULL);
	mu_assert_true(succ, "rz_socket_listen()");

	RzThread *th = rz_th_new(ping_back_th, port);

	RzStopPipeSelectResult spr = rz_stop_pipe_select_single(sp, sock, false, UT64_MAX);
	mu_assert_eq(spr, RZ_STOP_PIPE_SOCKET_READY, "stop pipe select");

	RzSocket *ch = rz_socket_accept(sock);
	mu_assert_notnull(ch, "accept");
	char buf[6] = { 0 };
	int r_sz = 0;
	while (r_sz < sizeof(buf) - 1) {
		spr = rz_stop_pipe_select_single(sp, ch, false, UT64_MAX);
		mu_assert_eq(spr, RZ_STOP_PIPE_SOCKET_READY, "stop pipe select");
		int r = rz_socket_read(ch, (ut8 *)buf + r_sz, sizeof(buf));
		if (r <= 0) {
			break;
		}
		r_sz += r;
	}
	mu_assert_eq(r_sz, sizeof(buf) - 1, "read");
	mu_assert_streq(buf, "hello", "read contents");
	rz_socket_close(ch);
	rz_socket_free(ch);

	rz_socket_close(sock);
	rz_socket_free(sock);

	rz_th_wait(th);
	mu_assert_notnull(rz_th_get_retv(th), "ping back");
	rz_th_free(th);

	rz_stop_pipe_free(sp);
	mu_end;
}

bool test_stop_pipe_stop() {
	char *port = "42589"; // arbitrary

	RzStopPipe *sp = rz_stop_pipe_new();
	mu_assert_notnull(sp, "rz_stop_pipe_new()");

	RzSocket *sock = rz_socket_new(false);
	sock->local = true;
	mu_assert_notnull(sock, "rz_socket_new()");
	bool succ = rz_socket_listen(sock, port, NULL);
	mu_assert_true(succ, "rz_socket_listen()");

	rz_stop_pipe_stop(sp);

	RzStopPipeSelectResult spr = rz_stop_pipe_select_single(sp, sock, false, UT64_MAX);
	mu_assert_eq(spr, RZ_STOP_PIPE_STOPPED, "stop pipe select");

	rz_socket_close(sock);
	rz_socket_free(sock);
	rz_stop_pipe_free(sp);
	mu_end;
}

bool test_stop_pipe_timeout() {
	char *port = "42590"; // arbitrary

	RzStopPipe *sp = rz_stop_pipe_new();
	mu_assert_notnull(sp, "rz_stop_pipe_new()");

	RzSocket *sock = rz_socket_new(false);
	sock->local = true;
	mu_assert_notnull(sock, "rz_socket_new()");
	bool succ = rz_socket_listen(sock, port, NULL);
	mu_assert_true(succ, "rz_socket_listen()");

	RzStopPipeSelectResult spr = rz_stop_pipe_select_single(sp, sock, false, 10);
	mu_assert_eq(spr, RZ_STOP_PIPE_TIMEOUT, "stop pipe select");

	rz_socket_close(sock);
	rz_socket_free(sock);
	rz_stop_pipe_free(sp);
	mu_end;
}

#define USE_PERTURBATOR !__WINDOWS__

#if USE_PERTURBATOR
/*
 * Run a thread that will spam our test process with (caught) signals,
 * so EINTRs are very likely to occur and we can test for them.
 */
static pid_t my_pid;
static bool perturbator_stop = false;
static RzThreadLock *perturbator_stop_lock;

static void *perturbator_th(void *user) {
	while (true) {
		rz_th_lock_enter(perturbator_stop_lock);
		bool stop = perturbator_stop;
		rz_th_lock_leave(perturbator_stop_lock);
		if (stop) {
			break;
		}
		kill(my_pid, SIGUSR1);
		usleep(20);
	}
	return NULL;
}

static void signal_handler(int sig) {}
#endif

bool test_http_upload_and_close_bounds(void) {
	int retlen = 99;
	// Short (< 40 bytes) payload must return NULL instead of underflowing str + len - 40.
	const char short_body[] = "----------\nContent-Disposition: form-data; \n\n";
	mu_assert_null(rz_socket_http_handle_upload((const ut8 *)short_body, 20, &retlen),
		"short upload rejected without underflow");
	mu_assert_eq(retlen, 0, "retlen reset to 0");

	// Payload where str + len - 40 precedes data must return NULL instead of negative datalen.
	const char neg_body[] = "----------\nContent-Disposition: form-data; a\nb\nc\nd";
	mu_assert_null(rz_socket_http_handle_upload((const ut8 *)neg_body, (int)strlen(neg_body), &retlen),
		"upload with end < data rejected");

	// Non-NUL-terminated heap buffer without Content-Disposition must not read OOB.
	const size_t raw_len = 64;
	ut8 *raw_buf = malloc(raw_len);
	mu_assert_notnull(raw_buf, "alloc non-NUL upload buffer");
	memset(raw_buf, 'A', raw_len);
	memcpy(raw_buf, "----------\n", 11);
	retlen = 99;
	mu_assert_null(rz_socket_http_handle_upload(raw_buf, (int)raw_len, &retlen),
		"non-NUL upload without Content-Disposition rejected without OOB read");
	mu_assert_eq(retlen, 0, "retlen reset to 0 on missing Content-Disposition");
	free(raw_buf);

	// Valid multipart upload in a non-NUL-terminated heap buffer extracts payload cleanly.
	const char valid_body[] =
		"----------boundary\r\n"
		"Content-Disposition: form-data; name=\"file\"; filename=\"a.bin\"\r\n"
		"Content-Type: application/octet-stream\r\n"
		"\r\n"
		"hello world"
		"\r\n------WebKitFormBoundary12345678901234--\r\n";
	size_t valid_len = sizeof(valid_body) - 1;
	ut8 *valid_buf = malloc(valid_len);
	mu_assert_notnull(valid_buf, "alloc valid upload buffer");
	memcpy(valid_buf, valid_body, valid_len);
	retlen = 0;
	ut8 *uploaded = rz_socket_http_handle_upload(valid_buf, (int)valid_len, &retlen);
	mu_assert_notnull(uploaded, "valid multipart upload extracted");
	mu_assert_eq(retlen, 11, "extracted payload length matches");
	mu_assert_streq((const char *)uploaded, "hello world", "extracted payload matches");
	free(uploaded);
	free(valid_buf);

	// rz_socket_http_close must free referer without leaking.
	RzSocketHTTPRequest *req = RZ_NEW0(RzSocketHTTPRequest);
	mu_assert_notnull(req, "alloc http req");
	req->referer = rz_str_dup("http://example.invalid/");
	rz_socket_http_close(req);
	rz_socket_http_close(NULL);
	mu_end;
}

bool test_socket_proc_close_safety(void) {
	mu_assert_eq(rz_socket_proc_close(NULL), -1, "rz_socket_proc_close(NULL) returns -1");

	RzSocketProc sp_neg = { .fd0 = { -1, -1 }, .fd1 = { -1, -1 }, .pid = -1 };
	mu_assert_eq(rz_socket_proc_close(&sp_neg), 0, "rz_socket_proc_close with pid -1 does not kill");

	RzSocketProc sp_zero = { .fd0 = { -1, -1 }, .fd1 = { -1, -1 }, .pid = 0 };
	mu_assert_eq(rz_socket_proc_close(&sp_zero), 0, "rz_socket_proc_close with pid 0 does not kill");

	mu_end;
}

bool all_tests() {
#if USE_PERTURBATOR
	my_pid = getpid();
	perturbator_stop_lock = rz_th_lock_new(false);
	rz_sys_signal(SIGUSR1, signal_handler);
	RzThread *pert = rz_th_new(perturbator_th, NULL);
#endif

	mu_run_test(test_socket_tcp);
	mu_run_test(test_stop_pipe_nostop);
	mu_run_test(test_stop_pipe_stop);
	mu_run_test(test_stop_pipe_timeout);
	mu_run_test(test_http_upload_and_close_bounds);
	mu_run_test(test_socket_proc_close_safety);

#if USE_PERTURBATOR
	rz_th_lock_enter(perturbator_stop_lock);
	perturbator_stop = true;
	rz_th_lock_leave(perturbator_stop_lock);
	rz_th_wait(pert);
	rz_th_free(pert);
	rz_th_lock_free(perturbator_stop_lock);
#endif
	return tests_passed != tests_run;
}

mu_main(all_tests)
