// SPDX-FileCopyrightText: 2026 doomedraven <doomedraven@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_core.h>
#include <rz_util/rz_json.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

#define RPC_ERR_PARSE_ERROR      (-32700)
#define RPC_ERR_INVALID_REQUEST  (-32600)
#define RPC_ERR_METHOD_NOT_FOUND (-32601)
#define RPC_ERR_INVALID_PARAMS   (-32602)
#define RPC_MAX_FRAME_BYTES      (16u * 1024u * 1024u)
#define RPC_MAX_HEADERS          32u
#define RPC_LINE_INIT_CAP        1024u
#define RPC_MAX_DIAGNOSTICS      64u
#define RPC_MAX_DIAG_MSG_BYTES   512u

typedef struct {
	RzLogLevel level;
	char *msg;
} RpcDiagEntry;

typedef struct {
	RpcDiagEntry entries[RPC_MAX_DIAGNOSTICS];
	size_t count;
	size_t dropped;
} RpcDiagCapture;

static const char *rpc_log_level_str(RzLogLevel level) {
	switch (level) {
	case RZ_LOGLVL_DEBUG: return "DEBUG";
	case RZ_LOGLVL_VERBOSE: return "VERBOSE";
	case RZ_LOGLVL_INFO: return "INFO";
	case RZ_LOGLVL_WARN: return "WARN";
	case RZ_LOGLVL_ERROR: return "ERROR";
	case RZ_LOGLVL_FATAL: return "FATAL";
	default: return "UNKNOWN";
	}
}

static void rpc_diag_observer(RzLogLevel level, const char *msg, void *user) {
	RpcDiagCapture *cap = (RpcDiagCapture *)user;
	if (!cap || !msg || level < RZ_LOGLVL_WARN) {
		return;
	}
	if (cap->count >= RPC_MAX_DIAGNOSTICS) {
		cap->dropped++;
		return;
	}
	size_t len = strlen(msg);
	while (len > 0 && (msg[len - 1] == '\n' || msg[len - 1] == '\r')) {
		len--;
	}
	if (len > RPC_MAX_DIAG_MSG_BYTES) {
		len = RPC_MAX_DIAG_MSG_BYTES;
	}
	char *copy = malloc(len + 1);
	if (!copy) {
		cap->dropped++;
		return;
	}
	memcpy(copy, msg, len);
	copy[len] = '\0';
	cap->entries[cap->count].level = level;
	cap->entries[cap->count].msg = copy;
	cap->count++;
}

static void rpc_diag_capture_fini(RZ_NONNULL RpcDiagCapture *cap) {
	for (size_t i = 0; i < cap->count; i++) {
		free(cap->entries[i].msg);
	}
	cap->count = 0;
	cap->dropped = 0;
}

static bool rpc_is_valid_id(RZ_NULLABLE const RzJson *id_node) {
	if (!id_node) {
		return true;
	}
	return id_node->type == RZ_JSON_NULL ||
		id_node->type == RZ_JSON_STRING ||
		id_node->type == RZ_JSON_INTEGER ||
		id_node->type == RZ_JSON_DOUBLE;
}

static void rpc_write_id(RZ_NONNULL PJ *pj, RZ_NULLABLE const RzJson *id_node) {
	pj_k(pj, "id");
	if (!id_node || id_node->type == RZ_JSON_NULL) {
		pj_null(pj);
	} else {
		rz_json_to_pj(id_node, pj, false);
	}
}

static RZ_OWN char *rpc_make_error(RZ_NULLABLE const RzJson *id_node, int code, RZ_NONNULL const char *message) {
	PJ *pj = pj_new();
	if (!pj) {
		return NULL;
	}
	pj_o(pj);
	pj_ks(pj, "jsonrpc", "2.0");
	rpc_write_id(pj, id_node);
	pj_ko(pj, "error");
	pj_ki(pj, "code", code);
	pj_ks(pj, "message", message);
	pj_end(pj);
	pj_end(pj);
	return pj_drain(pj);
}

static size_t rpc_utf8_prefix_len(RZ_NONNULL const char *s, size_t len, size_t max_bytes) {
	if (len <= max_bytes) {
		return len;
	}
	size_t n = max_bytes;
	while (n > 0 && (((ut8)s[n] & 0xc0) == 0x80)) {
		n--;
	}
	return n;
}

static bool rpc_is_json_ws(char c) {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static const char *rpc_extract_cmd_param(RZ_NULLABLE const RzJson *params, RZ_OUT ut64 *max_bytes_out,
	RZ_OUT bool *has_timeout_out, RZ_OUT ut64 *timeout_out, RZ_OUT bool *want_diag_out) {
	*max_bytes_out = 0;
	*has_timeout_out = false;
	*timeout_out = 0;
	*want_diag_out = false;
	if (!params) {
		return NULL;
	}
	if (params->type == RZ_JSON_STRING) {
		return params->str_value;
	}
	if (params->type == RZ_JSON_OBJECT) {
		const RzJson *cmd_node = rz_json_get(params, "cmd");
		if (!cmd_node || cmd_node->type != RZ_JSON_STRING) {
			return NULL;
		}
		const RzJson *mb_node = rz_json_get(params, "max_bytes");
		if (mb_node && mb_node->type == RZ_JSON_INTEGER && mb_node->num.s_value > 0) {
			*max_bytes_out = (ut64)mb_node->num.s_value;
		}
		const RzJson *to_node = rz_json_get(params, "timeout");
		if (to_node && to_node->type == RZ_JSON_INTEGER && to_node->num.s_value >= 0) {
			*has_timeout_out = true;
			*timeout_out = (ut64)to_node->num.s_value;
		}
		const RzJson *diag_node = rz_json_get(params, "diagnostics");
		if (diag_node && diag_node->type == RZ_JSON_BOOLEAN) {
			*want_diag_out = (bool)diag_node->num.u_value;
		}
		return cmd_node->str_value;
	}
	return NULL;
}

static void rpc_write_cmdj_payload(RZ_NONNULL PJ *pj, RZ_NULLABLE char *out, size_t text_len, bool truncated) {
	const char *text = out ? out : "";
	if (truncated || !out || !rz_json_validate(text)) {
		pj_kb(pj, "json_valid", false);
		pj_ks(pj, "output", text);
		return;
	}

	size_t start = 0;
	while (start < text_len && rpc_is_json_ws(out[start])) {
		start++;
	}
	size_t end = text_len;
	while (end > start && rpc_is_json_ws(out[end - 1])) {
		end--;
	}
	size_t span_len = end - start;
	if (!memchr(out + start, '\n', span_len) && !memchr(out + start, '\r', span_len)) {
		out[end] = '\0';
		pj_kb(pj, "json_valid", true);
		pj_k(pj, "data");
		pj_raw(pj, out + start);
		return;
	}

	// Compact multi-line JSON so NDJSON responses never embed raw newlines.
	RzJson *parsed = rz_json_parse(out);
	if (parsed) {
		pj_kb(pj, "json_valid", true);
		pj_k(pj, "data");
		rz_json_to_pj(parsed, pj, false);
		rz_json_free(parsed);
	} else {
		pj_kb(pj, "json_valid", false);
		pj_ks(pj, "output", text);
	}
}

/**
 * \brief Dispatch a single JSON-RPC 2.0 request against \p core.
 *
 * Supported methods:
 * - `ping` / `rizin.ping`: returns `{pong: true, version: "..."}`
 * - `cmd` / `rizin.cmd`: executes command string (`params` as string or `{cmd, max_bytes}`),
 *   returns `{output, status, status_str, truncated, offset}`
 * - `cmdj` / `rizin.cmdj`: executes command string, validates strict RFC 8259 JSON, and embeds
 *   the JSON value in `data` (`json_valid: true`) or falls back to `output` (`json_valid: false`)
 * - `quit` / `shutdown`: sets `*should_exit = true` and returns `{ok: true}`
 *
 * \param core The RzCore instance.
 * \param request_json Raw JSON-RPC 2.0 request text.
 * \param should_exit Optional output flag set to true on `quit`/`shutdown` or `RZ_CMD_STATUS_EXIT`.
 * \return Owned JSON-RPC 2.0 response string, or NULL for notifications (no `id` field) or OOM.
 */
RZ_API RZ_OWN char *rz_core_rpc_dispatch(RZ_NONNULL RzCore *core, RZ_NONNULL const char *request_json, RZ_NULLABLE RZ_OUT bool *should_exit) {
	rz_return_val_if_fail(core && request_json, NULL);
	if (should_exit) {
		*should_exit = false;
	}

	if (!rz_json_validate(request_json)) {
		return rpc_make_error(NULL, RPC_ERR_PARSE_ERROR, "Parse error");
	}
	char *mutable_copy = rz_str_dup(request_json);
	if (!mutable_copy) {
		return NULL;
	}
	RzJson *req = rz_json_parse(mutable_copy);
	if (!req) {
		free(mutable_copy);
		return rpc_make_error(NULL, RPC_ERR_PARSE_ERROR, "Parse error");
	}
	if (req->type != RZ_JSON_OBJECT) {
		rz_json_free(req);
		free(mutable_copy);
		return rpc_make_error(NULL, RPC_ERR_INVALID_REQUEST, "Invalid Request");
	}

	const RzJson *id_node = rz_json_get(req, "id");
	if (!rpc_is_valid_id(id_node)) {
		rz_json_free(req);
		free(mutable_copy);
		return rpc_make_error(NULL, RPC_ERR_INVALID_REQUEST, "Invalid Request");
	}
	const bool is_notification = (id_node == NULL);
	const RzJson *method_node = rz_json_get(req, "method");
	if (!method_node || method_node->type != RZ_JSON_STRING || RZ_STR_ISEMPTY(method_node->str_value)) {
		char *err = is_notification ? NULL : rpc_make_error(id_node, RPC_ERR_INVALID_REQUEST, "Missing or invalid method");
		rz_json_free(req);
		free(mutable_copy);
		return err;
	}

	const char *method = method_node->str_value;
	const RzJson *params = rz_json_get(req, "params");
	char *resp = NULL;

	if (RZ_STR_EQ(method, "ping") || RZ_STR_EQ(method, "rizin.ping")) {
		if (!is_notification) {
			PJ *pj = pj_new();
			if (pj) {
				pj_o(pj);
				pj_ks(pj, "jsonrpc", "2.0");
				rpc_write_id(pj, id_node);
				pj_ko(pj, "result");
				pj_kb(pj, "pong", true);
				pj_ks(pj, "version", RZ_VERSION);
				pj_end(pj);
				pj_end(pj);
				resp = pj_drain(pj);
			}
		}
	} else if (RZ_STR_EQ(method, "quit") || RZ_STR_EQ(method, "shutdown")) {
		if (should_exit) {
			*should_exit = true;
		}
		if (!is_notification) {
			PJ *pj = pj_new();
			if (pj) {
				pj_o(pj);
				pj_ks(pj, "jsonrpc", "2.0");
				rpc_write_id(pj, id_node);
				pj_ko(pj, "result");
				pj_kb(pj, "ok", true);
				pj_end(pj);
				pj_end(pj);
				resp = pj_drain(pj);
			}
		}
	} else if (RZ_STR_EQ(method, "cmd") || RZ_STR_EQ(method, "rizin.cmd") ||
		RZ_STR_EQ(method, "cmdj") || RZ_STR_EQ(method, "rizin.cmdj")) {
		const bool want_json = RZ_STR_EQ(method, "cmdj") || RZ_STR_EQ(method, "rizin.cmdj");
		ut64 max_bytes = 0;
		bool has_timeout = false;
		ut64 req_timeout = 0;
		bool want_diag = false;
		const char *cmd = rpc_extract_cmd_param(params, &max_bytes, &has_timeout, &req_timeout, &want_diag);
		if (!cmd) {
			resp = is_notification ? NULL : rpc_make_error(id_node, RPC_ERR_INVALID_PARAMS, "Expected string or {cmd} params");
		} else {
			RpcDiagCapture diag_cap = { 0 };
			if (want_diag) {
				rz_log_add_observer(rpc_diag_observer, &diag_cap);
			}
			ut64 prev_timeout = core->cmd_timeout;
			if (has_timeout) {
				core->cmd_timeout = req_timeout;
			}
			RzCmdStatus cmd_status = RZ_CMD_STATUS_OK;
			char *out = rz_core_cmd_str_status(core, cmd, &cmd_status);
			if (has_timeout) {
				core->cmd_timeout = prev_timeout;
			}
			if (want_diag) {
				rz_log_del_observer(rpc_diag_observer, &diag_cap);
			}
			if (cmd_status == RZ_CMD_STATUS_EXIT && should_exit) {
				*should_exit = true;
			}
			size_t text_len = out ? strlen(out) : 0;
			bool truncated = false;
			if (out && max_bytes > 0 && text_len > max_bytes) {
				size_t keep = rpc_utf8_prefix_len(out, text_len, (size_t)max_bytes);
				out[keep] = '\0';
				text_len = keep;
				truncated = true;
			}

			if (!is_notification) {
				PJ *pj = pj_new();
				if (pj) {
					pj_o(pj);
					pj_ks(pj, "jsonrpc", "2.0");
					rpc_write_id(pj, id_node);
					pj_ko(pj, "result");
					pj_ki(pj, "status", (int)cmd_status);
					pj_ks(pj, "status_str", rz_cmd_status_tostring(cmd_status));
					pj_kb(pj, "truncated", truncated);
					pj_kn(pj, "offset", core->offset);
					if (want_diag) {
						pj_ka(pj, "diagnostics");
						for (size_t i = 0; i < diag_cap.count; i++) {
							pj_o(pj);
							pj_ks(pj, "level", rpc_log_level_str(diag_cap.entries[i].level));
							pj_ks(pj, "message", diag_cap.entries[i].msg);
							pj_end(pj);
						}
						pj_end(pj);
						if (diag_cap.dropped > 0) {
							pj_kn(pj, "diagnostics_dropped", diag_cap.dropped);
						}
					}
					if (want_json) {
						rpc_write_cmdj_payload(pj, out, text_len, truncated);
					} else {
						pj_ks(pj, "output", out ? out : "");
					}
					pj_end(pj);
					pj_end(pj);
					resp = pj_drain(pj);
				}
			}
			rpc_diag_capture_fini(&diag_cap);
			free(out);
		}
	} else {
		resp = is_notification ? NULL : rpc_make_error(id_node, RPC_ERR_METHOD_NOT_FOUND, "Method not found");
	}

	rz_json_free(req);
	free(mutable_copy);
	return resp;
}

static RZ_OWN char *rpc_read_line(RZ_NONNULL FILE *in, RZ_NONNULL RZ_OUT bool *err_out) {
	*err_out = false;
	size_t cap = RPC_LINE_INIT_CAP;
	size_t len = 0;
	char *buf = malloc(cap);
	if (!buf) {
		*err_out = true;
		return NULL;
	}
	for (;;) {
		size_t avail = cap - len;
		if (avail <= 1) {
			if (cap >= RPC_MAX_FRAME_BYTES) {
				free(buf);
				*err_out = true;
				return NULL;
			}
			size_t next_cap = cap * 2;
			if (next_cap > RPC_MAX_FRAME_BYTES) {
				next_cap = RPC_MAX_FRAME_BYTES;
			}
			char *grown = realloc(buf, next_cap);
			if (!grown) {
				free(buf);
				*err_out = true;
				return NULL;
			}
			buf = grown;
			cap = next_cap;
			avail = cap - len;
		}
		int chunk_cap = avail > (size_t)INT_MAX ? INT_MAX : (int)avail;
		if (!fgets(buf + len, chunk_cap, in)) {
			if (ferror(in)) {
				free(buf);
				*err_out = true;
				return NULL;
			}
			break;
		}
		size_t got = strlen(buf + len);
		if (got == 0) {
			// Embedded NUL byte in line stream.
			free(buf);
			*err_out = true;
			return NULL;
		}
		len += got;
		if (buf[len - 1] == '\n') {
			break;
		}
	}
	if (len == 0) {
		free(buf);
		return NULL;
	}
	buf[len] = '\0';
	return buf;
}

static bool rpc_parse_content_length(RZ_NONNULL const char *val, RZ_NONNULL RZ_OUT ut64 *len_out) {
	const char *p = val;
	while (*p == ' ' || *p == '\t') {
		p++;
	}
	if (!isdigit((unsigned char)*p)) {
		return false;
	}
	errno = 0;
	char *end = NULL;
	unsigned long long parsed = strtoull(p, &end, 10);
	if (errno != 0 || end == p) {
		return false;
	}
	while (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n') {
		end++;
	}
	if (*end != '\0' || parsed == 0 || parsed > RPC_MAX_FRAME_BYTES) {
		return false;
	}
	*len_out = (ut64)parsed;
	return true;
}

static bool rpc_is_header_start(RZ_NONNULL const char *line) {
	return !rz_str_ncasecmp(line, "Content-Length:", 15) ||
		!rz_str_ncasecmp(line, "Content-Type:", 13);
}

static RZ_OWN char *rpc_read_message(RZ_NONNULL FILE *in, RZ_NONNULL RZ_OUT bool *framed_out, RZ_NONNULL RZ_OUT bool *err_out) {
	*framed_out = false;
	*err_out = false;
	for (;;) {
		char *line = rpc_read_line(in, err_out);
		if (!line) {
			return NULL;
		}
		const char *p = line;
		while (*p && isspace((unsigned char)*p)) {
			p++;
		}
		if (*p == '\0') {
			free(line);
			continue;
		}
		if (rpc_is_header_start(p)) {
			*framed_out = true;
			bool has_length = false;
			ut64 content_len = 0;
			ut32 header_count = 0;
			char *cur = line;
			const char *cur_p = p;
			for (;;) {
				if (++header_count > RPC_MAX_HEADERS) {
					free(cur);
					*err_out = true;
					return NULL;
				}
				if (!rz_str_ncasecmp(cur_p, "Content-Length:", 15)) {
					ut64 parsed_len = 0;
					if (!rpc_parse_content_length(cur_p + 15, &parsed_len) ||
						(has_length && parsed_len != content_len)) {
						free(cur);
						*err_out = true;
						return NULL;
					}
					content_len = parsed_len;
					has_length = true;
				}
				free(cur);
				cur = rpc_read_line(in, err_out);
				if (!cur) {
					*err_out = true;
					return NULL;
				}
				if (cur[0] == '\n' || (cur[0] == '\r' && cur[1] == '\n')) {
					free(cur);
					break;
				}
				cur_p = cur;
				while (*cur_p == ' ' || *cur_p == '\t') {
					cur_p++;
				}
			}
			if (!has_length) {
				*err_out = true;
				return NULL;
			}
			char *payload = malloc((size_t)content_len + 1);
			if (!payload) {
				*err_out = true;
				return NULL;
			}
			if (fread(payload, 1, (size_t)content_len, in) != (size_t)content_len) {
				free(payload);
				*err_out = true;
				return NULL;
			}
			payload[content_len] = '\0';
			return payload;
		}
		return line;
	}
}

/**
 * \brief Run a synchronous JSON-RPC 2.0 request/response loop over \p in and \p out.
 *
 * Accepts both newline-delimited JSON (NDJSON) and `Content-Length: N\r\n\r\n`
 * LSP-style framed messages (with headers in any order), replying in the matching
 * framing format.
 *
 * \param core The RzCore instance.
 * \param in Input stream (e.g. `stdin`).
 * \param out Output stream (e.g. isolated `stdout`).
 * \return 0 on clean exit / EOF, non-zero on framing or I/O error.
 */
RZ_API int rz_core_rpc_loop(RZ_NONNULL RzCore *core, RZ_NONNULL FILE *in, RZ_NONNULL FILE *out) {
	rz_return_val_if_fail(core && in && out, 1);

	for (;;) {
		bool framed = false;
		bool read_err = false;
		char *req = rpc_read_message(in, &framed, &read_err);
		if (!req) {
			return read_err ? 1 : 0;
		}
		bool should_exit = false;
		char *resp = rz_core_rpc_dispatch(core, req, &should_exit);
		free(req);
		if (resp) {
			int wret;
			if (framed) {
				size_t rlen = strlen(resp);
				wret = fprintf(out, "Content-Length: %zu\r\n\r\n%s", rlen, resp);
			} else {
				wret = fprintf(out, "%s\n", resp);
			}
			free(resp);
			if (wret < 0 || fflush(out) != 0 || ferror(out)) {
				return 1;
			}
		}
		if (should_exit) {
			break;
		}
	}
	return 0;
}
