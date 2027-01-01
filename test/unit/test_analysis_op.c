// SPDX-FileCopyrightText: 2021 GustavoLCR <gugulcr@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_analysis.h>
#include <rz_core.h>
#include "minunit.h"
#include "test_config.h"

#define SWITCH_TO_ARCH_BITS(arch, bits) \
	do { \
		mu_assert_true(rz_analysis_use(analysis, arch), "select " arch); \
		mu_assert_true(rz_analysis_set_bits(analysis, bits), "set " arch " bits"); \
	} while (0)

bool test_rz_analysis_op_val() {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	RzAnalysisOp op;
	SWITCH_TO_ARCH_BITS("x86", 64);
	// mov rax, [rbx+rcx+4]
	rz_analysis_op_init(&op);
	int len = rz_analysis_op(analysis, &op, 0, (const ut8 *)"\x48\x8b\x44\x0b\x04", 5, RZ_ANALYSIS_OP_MASK_VAL);
	mu_assert_eq(len, 5, "Op is of size 5");
	mu_assert_eq(op.dst->type, RZ_ANALYSIS_VAL_REG, "Destination should be reg");
	mu_assert_streq(op.dst->reg->name, "rax", "Dst reg should be rax");
	mu_assert_eq(op.src[0]->type, RZ_ANALYSIS_VAL_MEM, "Source should be mem");
	mu_assert_streq(op.src[0]->reg->name, "rbx", "Source reg base should be rbx");
	mu_assert_streq(op.src[0]->regdelta->name, "rcx", "Source reg delta should be rcx");
	mu_assert_eq(op.src[0]->delta, 4, "Source delta should be 4");
	rz_analysis_op_fini(&op);

	rz_analysis_op_init(&op);
	len = rz_analysis_op(analysis, &op, 0, (const ut8 *)"\x48\xc7\xc0\x04\x00\x00\x00", 7, RZ_ANALYSIS_OP_MASK_VAL);
	mu_assert_eq(len, 7, "Op is of size 7");
	mu_assert_eq(op.dst->type, RZ_ANALYSIS_VAL_REG, "Destination should be reg");
	mu_assert_eq(op.src[0]->type, RZ_ANALYSIS_VAL_IMM, "Source should be imm");
	mu_assert_eq(op.src[0]->imm, 4, "Source imm should be 4");
	rz_analysis_op_fini(&op);

	SWITCH_TO_ARCH_BITS("arm", 64);
	// ldr x1, [x2, x3]
	rz_analysis_op_init(&op);
	len = rz_analysis_op(analysis, &op, 0, (const ut8 *)"\x41\x68\x63\xf8", 4, RZ_ANALYSIS_OP_MASK_VAL);
	mu_assert_eq(len, 4, "Op is of size 4");
	mu_assert_eq(op.dst->type, RZ_ANALYSIS_VAL_REG, "Destination should be reg");
	mu_assert_streq(op.dst->reg->name, "x1", "Dst reg should be x1");
	mu_assert_eq(op.src[0]->type, RZ_ANALYSIS_VAL_MEM, "Source should be mem");
	mu_assert_streq(op.src[0]->reg->name, "x2", "Source reg base should be x2");
	mu_assert_streq(op.src[0]->regdelta->name, "x3", "Source reg base should be x3");
	rz_analysis_op_fini(&op);
	// mov x1, 400
	rz_analysis_op_init(&op);
	len = rz_analysis_op(analysis, &op, 0, (const ut8 *)"\x01\x32\x80\xd2", 4, RZ_ANALYSIS_OP_MASK_VAL);
	mu_assert_eq(len, 4, "Op is of size 4");
	mu_assert_eq(op.dst->type, RZ_ANALYSIS_VAL_REG, "Destination should be reg");
	mu_assert_streq(op.dst->reg->name, "x1", "Dst reg should be x1");
	mu_assert_eq(op.src[0]->type, RZ_ANALYSIS_VAL_IMM, "Source should be imm");
	mu_assert_eq(op.src[0]->imm, 400, "Source imm should be 400");
	rz_analysis_op_fini(&op);

	SWITCH_TO_ARCH_BITS("arm", 32);
	// ldr r1, [ r2, r3 ]
	rz_analysis_op_init(&op);
	len = rz_analysis_op(analysis, &op, 0, (const ut8 *)"\x03\x10\x92\xe7", 4, RZ_ANALYSIS_OP_MASK_VAL);
	mu_assert_eq(len, 4, "Op is of size 4");
	mu_assert_eq(op.dst->type, RZ_ANALYSIS_VAL_REG, "Destination should be reg");
	mu_assert_streq(op.dst->reg->name, "r1", "Dst reg should be r1");
	mu_assert_eq(op.src[0]->type, RZ_ANALYSIS_VAL_MEM, "Source should be mem");
	mu_assert_streq(op.src[0]->reg->name, "r2", "Source reg base should be r2");
	mu_assert_streq(op.src[0]->regdelta->name, "r3", "Source reg base should be r3");
	rz_analysis_op_fini(&op);

	SWITCH_TO_ARCH_BITS("arm", 16);
	// ldr r1, [ r2, r3 ]
	rz_analysis_op_init(&op);
	len = rz_analysis_op(analysis, &op, 0, (const ut8 *)"\xd1\x58", 2, RZ_ANALYSIS_OP_MASK_VAL);
	mu_assert_eq(len, 2, "Op is of size 2");
	mu_assert_eq(op.dst->type, RZ_ANALYSIS_VAL_REG, "Destination should be reg");
	mu_assert_streq(op.dst->reg->name, "r1", "Dst reg should be r1");
	mu_assert_eq(op.src[0]->type, RZ_ANALYSIS_VAL_MEM, "Source should be mem");
	mu_assert_streq(op.src[0]->reg->name, "r2", "Source reg base should be r2");
	mu_assert_streq(op.src[0]->regdelta->name, "r3", "Source reg base should be r3");
	rz_analysis_op_fini(&op);

#if TEST_HAVE_RISCV_CS
	SWITCH_TO_ARCH_BITS("riscv", 32);
	rz_analysis_set_cpu(analysis, "rv32i2p0_c2p0");
	// lw s10, 64(sp)
	rz_analysis_op_init(&op);
	len = rz_analysis_op(analysis, &op, 0, (const ut8 *)"\x06\x4d", 2, RZ_ANALYSIS_OP_MASK_VAL);
	mu_assert_eq(len, 2, "Op is of size 2");
	mu_assert_eq(op.dst->type, RZ_ANALYSIS_VAL_REG, "Destination should be reg");
	mu_assert_streq(op.dst->reg->name, "s10", "Dst reg should be s10");
	mu_assert_eq(op.src[0]->type, RZ_ANALYSIS_VAL_MEM, "Source should be mem");
	mu_assert_streq(op.src[0]->reg->name, "sp", "Source reg base should be sp");
	mu_assert_eq(op.src[0]->delta, 64, "Source delta should be 64");
	rz_analysis_op_fini(&op);
	// sw s0, 136(sp)
	rz_analysis_op_init(&op);
	len = rz_analysis_op(analysis, &op, 0, (const ut8 *)"\x22\xc5", 2, RZ_ANALYSIS_OP_MASK_VAL);
	mu_assert_eq(len, 2, "Op is of size 2");
	mu_assert_eq(op.dst->type, RZ_ANALYSIS_VAL_MEM, "Destination should be mem");
	mu_assert_streq(op.dst->reg->name, "sp", "Dst reg should be s10");
	mu_assert_eq(op.dst->delta, 136, "Source delta should be 64");
	mu_assert_eq(op.src[0]->type, RZ_ANALYSIS_VAL_REG, "Source should be reg");
	mu_assert_streq(op.src[0]->reg->name, "s0", "Source reg base should be s0");
	rz_analysis_op_fini(&op);
#endif

	rz_analysis_free(analysis);
	mu_end;
}

bool test_rz_core_analysis_bytes() {
	RzCore *core = rz_core_new();
	rz_core_arch_configure(core, "x86", 64, NULL, NULL, NULL);

	ut8 buf[128];
	int len = rz_hex_str2bin("554889e5897dfc", buf);
	RzIterator iter = (RzIterator){ 0 };
	mu_assert_true(rz_core_analysis_bytes(core, core->offset, buf, len, 0, &iter), "rz_core_analysis_bytes failed");

	RzCoreDecodedBytes *ab = rz_iterator_next(&iter);
	mu_assert_streq(ab->opcode, "push rbp", "rz_core_analysis_bytes opcode");

	ab = rz_iterator_next(&iter);
	mu_assert_streq(ab->opcode, "mov rbp, rsp", "rz_core_analysis_bytes opcode");
	mu_assert_streq(ab->pseudo, "rbp = rsp", "rz_core_analysis_bytes pseudo");

	ab = rz_iterator_next(&iter);
	mu_assert_streq(ab->opcode, "mov dword [rbp-0x04], edi", "rz_core_analysis_bytes opcode");
	mu_assert_streq(ab->pseudo, "dword [rbp-0x04] = edi", "rz_core_analysis_bytes pseudo");

	rz_iterator_fini(&iter);
	rz_core_free(core);
	mu_end;
}

bool test_rz_core_analysis_bytes_respect_buffer_len() {
	RzCore *core = rz_core_new();
	rz_core_arch_configure(core, "x86", 64, NULL, NULL, NULL);

	// 7 bytes = 3 ops: push rbp; mov rbp, rsp; mov dword [rbp-0x04], edi
	ut8 buf[128];
	int len = rz_hex_str2bin("554889e5897dfc", buf);

	// max_ops larger than the number of ops fitting in the buffer must not
	// make the iterator decode past the end of the provided buffer.
	RzIterator iter = (RzIterator){ 0 };
	mu_assert_true(rz_core_analysis_bytes(core, core->offset, buf, len, 100, &iter), "rz_core_analysis_bytes failed");
	int count = 0;
	RzCoreDecodedBytes *ab;
	while ((ab = rz_iterator_next(&iter))) {
		count++;
		mu_assert_true(ab->an_op.addr >= core->offset && ab->an_op.addr < (ut64)core->offset + len, "op addr must be inside the provided buffer");
	}
	mu_assert_eq(count, 3, "the iterator must stop at the end of the buffer even when max_ops is not reached");
	rz_iterator_fini(&iter);

	// max_ops smaller than the ops fitting in the buffer still wins
	RzIterator iter2 = (RzIterator){ 0 };
	mu_assert_true(rz_core_analysis_bytes(core, core->offset, buf, len, 2, &iter2), "rz_core_analysis_bytes failed");
	count = 0;
	while ((ab = rz_iterator_next(&iter2))) {
		count++;
	}
	mu_assert_eq(count, 2, "max_ops must still be honored");
	rz_iterator_fini(&iter2);

	rz_core_free(core);
	mu_end;
}

bool test_rz_core_analysis_bytes_short_tail() {
	// ARM64 decodes a 4-byte op from the short tail, MIPS rejects it as invalid
	static const struct {
		const char *arch;
		int bits;
	} archs[] = { { "arm", 64 }, { "mips", 32 } };
	// only the first byte belongs to the range, the rest must never leak into the op
	const ut8 buf[] = { 0x00, 0xaa, 0xbb, 0xcc };

	for (size_t i = 0; i < RZ_ARRAY_SIZE(archs); i++) {
		RzCore *core = rz_core_new();
		rz_core_arch_configure(core, archs[i].arch, archs[i].bits, NULL, NULL, NULL);
		RzIterator iter = (RzIterator){ 0 };
		mu_assert_true(rz_core_analysis_bytes(core, 0, buf, 1, 1, &iter), "rz_core_analysis_bytes failed");
		RzCoreDecodedBytes *ab = rz_iterator_next(&iter);
		mu_assert_notnull(ab, "a 1-byte range must still yield an op");
		mu_assert_streq(ab->opcode, "invalid", "a truncated op is invalid");
		mu_assert_streq(ab->bytes, "00", "the op bytes must not go past the range");
		mu_assert_null(rz_iterator_next(&iter), "max_ops must be honored");
		rz_iterator_fini(&iter);
		rz_core_free(core);
	}
	mu_end;
}

bool test_rz_core_analysis_bytes_from_io() {
	RzCore *core = rz_core_new();
	rz_io_open_at(core->io, "malloc://0x1000", RZ_PERM_RWX, 0644, 0, NULL);
	rz_core_arch_configure(core, "x86", 64, NULL, NULL, NULL);
	// more ops than one io window holds, so the iterator has to refill it
	ut8 nops[0x600];
	memset(nops, 0x90, sizeof(nops));
	mu_assert_true(rz_io_write_at(core->io, 0, nops, sizeof(nops)), "write the ops");

	RzIterator iter = (RzIterator){ 0 };
	mu_assert_true(rz_core_analysis_bytes(core, 0, NULL, 0, sizeof(nops), &iter), "rz_core_analysis_bytes from io");
	ut64 count = 0;
	RzCoreDecodedBytes *ab;
	while ((ab = rz_iterator_next(&iter))) {
		mu_assert_eq(ab->an_op.addr, count, "op address");
		mu_assert_streq(ab->opcode, "nop", "op read from io");
		count++;
	}
	mu_assert_eq(count, sizeof(nops), "max_ops is the only limit");
	rz_iterator_fini(&iter);

	mu_assert_true(rz_core_analysis_bytes(core, 0, NULL, 3, 0, &iter), "rz_core_analysis_bytes from io, byte limit");
	count = 0;
	while (rz_iterator_next(&iter)) {
		count++;
	}
	mu_assert_eq(count, 3, "n_bytes is the only limit");
	rz_iterator_fini(&iter);

	mu_assert_false(rz_core_analysis_bytes(core, 0, NULL, 0, 0, &iter), "no limit at all");
	rz_core_free(core);
	mu_end;
}

bool test_rz_core_print_disasm() {
	RzCore *core = rz_core_new();
	rz_io_open_at(core->io, "malloc://0x100", RZ_PERM_RX, 0644, 0, NULL); // needed to get arrow info (is_valid_offset checks)
	rz_core_arch_configure(core, "x86", 64, NULL, NULL, NULL);

	rz_config_set_b(core->config, "asm.lines", false); // arrow info in struct, but not in textual disasm
	ut8 buf[128];
	int len = rz_hex_str2bin("554889e5897dfcebf8", buf);
	RzPVector *vec = rz_pvector_new((RzPVectorFree)rz_analysis_disasm_text_free);
	RzCoreDisasmOptions options = {
		.vec = vec,
		.cbytes = 1,
	};
	mu_assert_notnull(vec, "rz_core_print_disasm vec not null");
	rz_core_print_disasm(core, 0, buf, len, len, NULL, &options);

	mu_assert_eq(rz_pvector_len(vec), 4, "rz_core_print_disasm len");
	RzAnalysisDisasmText *t = rz_pvector_at(vec, 0);
	mu_assert_eq(t->offset, 0, "rz_core_print_disasm offset");
	mu_assert_eq(t->arrow, UT64_MAX, "rz_core_print_disasm arrow");
	mu_assert_streq_free(rz_str_trim_dup(t->text),
		"\x1b[32m\x1b[7m0x00000000\x1b[0m      \x1b[35mpush\x1b[0m\x1b[37m  \x1b[0m\x1b[36mrbp\x1b[0m\x1b[0m\x1b[0m",
		"rz_core_print_disasm text");

	t = rz_pvector_at(vec, 1);
	mu_assert_eq(t->offset, 1, "rz_core_print_disasm offset");
	mu_assert_eq(t->arrow, UT64_MAX, "rz_core_print_disasm arrow");
	mu_assert_streq_free(rz_str_trim_dup(t->text),
		"\x1b[32m0x00000001\x1b[0m      \x1b[37mmov\x1b[0m\x1b[37m   \x1b[0m\x1b[36mrbp\x1b[0m\x1b[37m, \x1b[0m\x1b[36mrsp\x1b[0m\x1b[0m\x1b[0m",
		"rz_core_print_disasm text");

	t = rz_pvector_at(vec, 2);
	mu_assert_eq(t->offset, 4, "rz_core_print_disasm offset");
	mu_assert_eq(t->arrow, UT64_MAX, "rz_core_print_disasm arrow");
	mu_assert_streq_free(rz_str_trim_dup(t->text),
		"\x1b[32m0x00000004\x1b[0m      \x1b[37mmov\x1b[0m\x1b[37m   \x1b[0m\x1b[37mdword\x1b[0m\x1b[37m [\x1b[0m\x1b[36mrbp\x1b[0m\x1b[37m-\x1b[0m\x1b[33m0x04\x1b[0m\x1b[37m], \x1b[0m\x1b[36medi\x1b[0m\x1b[0m\x1b[0m",
		"rz_core_print_disasm text");

	t = rz_pvector_at(vec, 3);
	mu_assert_eq(t->offset, 7, "rz_core_print_disasm offset");
	mu_assert_eq(t->arrow, 1, "rz_core_print_disasm arrow");
	mu_assert_streq_free(rz_str_trim_dup(t->text),
		"\x1b[32m0x00000007\x1b[0m      \x1b[32mjmp\x1b[0m\x1b[37m   \x1b[0m\x1b[33m0x1\x1b[0m\x1b[0m\x1b[0m",
		"rz_core_print_disasm text");

	rz_core_free(core);
	rz_pvector_free(vec);
	mu_end;
}

static int decode_refline_op(void *user, ut64 addr, RzAnalysisOp *op) {
	RzCore *core = user;
	ut8 buf[4];
	if (!rz_io_read_at_mapped(core->io, addr, buf, sizeof(buf))) {
		return 0;
	}
	return rz_analysis_op(core->analysis, op, addr, buf, sizeof(buf), RZ_ANALYSIS_OP_MASK_BASIC);
}

static bool test_counted_refline_range(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	ut64 base = 0x100000000ULL;
	mu_assert_notnull(rz_io_open_at(core->io, "malloc://256", RZ_PERM_RWX, 0644, base, NULL), "map");
	mu_assert_true(rz_core_arch_configure(core, "x86", 64, NULL, NULL, NULL), "x86");
	const ut8 code[] = { 0xeb, 1, 0x90, 0xeb, 0xfb };
	mu_assert_true(rz_io_write_at(core->io, base + 128, code, sizeof(code)), "two short jumps");
	mu_assert_true(rz_meta_set(core->analysis, RZ_META_TYPE_HIDE, base, 128, NULL), "hidden first row");
	RzPVector *refs = rz_analysis_reflines_get_count(core->analysis, base, 3, false, false, decode_refline_op, core);
	mu_assert_notnull(refs, "three-row listing");
	mu_assert_eq(rz_pvector_len(refs), 0, "the jump destination is the first byte after the listing");
	rz_pvector_free(refs);
	refs = rz_analysis_reflines_get_count(core->analysis, base, 4, false, false, decode_refline_op, core);
	mu_assert_notnull(refs, "four-row listing");
	mu_assert_eq(rz_pvector_len(refs), 2, "both jump destinations are now visible");
	RzAnalysisRefline *jump = rz_pvector_at(refs, 0);
	mu_assert_eq(jump->from, base + 128, "first jump");
	mu_assert_eq(jump->to, base + 131, "forward destination");
	jump = rz_pvector_at(refs, 1);
	mu_assert_eq(jump->to, base + 128, "backward destination");
	rz_pvector_free(refs);

	rz_analysis_set_max_reflines(core->analysis, 1);
	const ut8 capped[] = { 0xeb, 0x7e, 0xeb, 0x7c, 0x90, 0xeb, 0xfb, 0x90 };
	ut64 addr = base + 200;
	mu_assert_true(rz_io_write_at(core->io, addr, capped, sizeof(capped)), "two external jumps before an internal jump");
	refs = rz_analysis_reflines_get_count(core->analysis, addr, 5, false, false, decode_refline_op, core);
	mu_assert_notnull(refs, "counted listing with a one-line budget");
	mu_assert_eq(rz_pvector_len(refs), 1, "only visible targets consume the budget");
	jump = rz_pvector_at(refs, 0);
	mu_assert_eq(jump->from, addr + 5, "source after both external jumps");
	mu_assert_eq(jump->to, addr + 2, "visible backward target");
	rz_pvector_free(refs);
	refs = rz_analysis_reflines_get(core->analysis, addr, capped, sizeof(capped), -1, false, false);
	mu_assert_notnull(refs, "byte-bounded listing");
	mu_assert_eq(rz_pvector_len(refs), 1, "same budget for a byte range");
	jump = rz_pvector_at(refs, 0);
	mu_assert_eq(jump->to, addr + 2, "same backward target");
	rz_pvector_free(refs);
	refs = rz_analysis_reflines_get_count(core->analysis, addr, 5, true, false, decode_refline_op, core);
	mu_assert_notnull(refs, "external lines enabled");
	mu_assert_eq(rz_pvector_len(refs), 1, "strict cap includes external lines");
	jump = rz_pvector_at(refs, 0);
	mu_assert_eq(jump->to, addr + 128, "first external target");
	rz_pvector_free(refs);
	refs = rz_analysis_reflines_get_count(core->analysis, base, 4, false, false, decode_refline_op, core);
	mu_assert_notnull(refs, "forward jump after a metadata row");
	mu_assert_eq(rz_pvector_len(refs), 1, "later visible edges respect the budget");
	jump = rz_pvector_at(refs, 0);
	mu_assert_eq(jump->to, base + 131, "first target lies on the last row");
	rz_pvector_free(refs);
	rz_core_free(core);
	mu_end;
}

static bool test_disasm_borrowed_prefix(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	mu_assert_notnull(rz_io_open_at(core->io, "malloc://256", RZ_PERM_RWX, 0644, 0, NULL), "map");
	mu_assert_true(rz_core_arch_configure(core, "x86", 64, NULL, NULL, NULL), "x86");
	ut8 prefix[] = { 0x90, 0x48 };
	const ut8 mapped[] = { 0xcc, 0xcc, 0x89, 0xe5, 0xc3 };
	mu_assert_true(rz_io_write_at(core->io, 0, mapped, sizeof(mapped)), "mapped tail");
	RzPVector *rows = rz_pvector_new((RzPVectorFree)rz_analysis_disasm_text_free);
	mu_assert_notnull(rows, "output");
	RzCoreDisasmOptions options = { .vec = rows };
	int consumed = rz_core_print_disasm(core, 0, prefix, sizeof(prefix), 3, NULL, &options);
	mu_assert_eq(consumed, 5, "nop, mov and ret across the supplied prefix");
	mu_assert_eq(rz_pvector_len(rows), 3, "instruction count");
	RzAnalysisDisasmText *row = rz_pvector_at(rows, 2);
	mu_assert_eq(row->offset, 4, "ret address");
	rz_pvector_clear(rows);
	options.cbytes = true;
	consumed = rz_core_print_disasm(core, 0, prefix, 1, 3, NULL, &options);
	mu_assert_eq(consumed, 1, "explicit byte limit");
	mu_assert_eq(rz_pvector_len(rows), 1, "bounded row count");
	rz_pvector_free(rows);
	rz_core_free(core);
	mu_end;
}

static bool test_avr_op_input_size(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	mu_assert_true(rz_core_arch_configure(core, "avr", 8, NULL, NULL, NULL), "avr");
	rz_config_set_b(core->config, "cfg.bigendian", false);
	const ut8 code[] = { 0x00, 0x10, 0x0c, 0x94, 0x05, 0x00 }; // cpse r0, r0; jmp 0xa
	RzAnalysisOp op;
	int size = rz_analysis_op(core->analysis, &op, 0, code, 2, RZ_ANALYSIS_OP_MASK_IL | RZ_ANALYSIS_OP_MASK_ESIL);
	mu_assert_eq(size, 2, "a skip is a complete two-byte instruction");
	mu_assert_eq(op.fail, 2, "fallthrough is known without lookahead");
	mu_assert_eq(op.jump, UT64_MAX, "the skipped instruction is unavailable");
	mu_assert_null(op.il_op, "unknown skip target");
	mu_assert_streq(rz_strbuf_get(&op.esil), "", "no fabricated ESIL jump");
	rz_analysis_op_fini(&op);
	size = rz_analysis_op(core->analysis, &op, 0, code, 3, RZ_ANALYSIS_OP_MASK_INPUT_SIZE);
	mu_assert_eq(size, -4, "the following opcode word is incomplete");
	rz_analysis_op_fini(&op);
	size = rz_analysis_op(core->analysis, &op, 0, code, 4, RZ_ANALYSIS_OP_MASK_INPUT_SIZE);
	mu_assert_eq(size, 2, "the skipped operand is unnecessary");
	mu_assert_eq(op.jump, 6, "skip a four-byte jump");
	rz_analysis_op_fini(&op);
	size = rz_analysis_op(core->analysis, &op, 2, code + 2, 2, RZ_ANALYSIS_OP_MASK_INPUT_SIZE);
	mu_assert_eq(size, -4, "decoding the jump itself needs its operand");
	rz_analysis_op_fini(&op);
	rz_core_free(core);
	mu_end;
}

static bool test_wasm_op_input_size(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	mu_assert_true(rz_core_arch_configure(core, "wasm", 32, NULL, NULL, NULL), "wasm");
	const ut8 table[] = { 0x0e, 2, 0, 0x80, 1, 0 };
	RzAnalysisOp op;
	int size = rz_analysis_op(core->analysis, &op, 0, table, 2, RZ_ANALYSIS_OP_MASK_BASIC);
	rz_analysis_op_fini(&op);
	mu_assert_eq(size, -1, "legacy result for incomplete input");
	size = rz_analysis_op(core->analysis, &op, 0, table, 2, RZ_ANALYSIS_OP_MASK_INPUT_SIZE);
	rz_analysis_op_fini(&op);
	mu_assert_eq(size, -5, "two labels and a default require at least three more bytes");
	size = rz_analysis_op(core->analysis, &op, 0, table, sizeof(table), RZ_ANALYSIS_OP_MASK_INPUT_SIZE);
	rz_analysis_op_fini(&op);
	mu_assert_eq(size, sizeof(table), "complete table ends at the last input byte");
	rz_core_free(core);
	mu_end;
}

bool test_rz_core_print_disasm_resolve_aav_symbols() {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new failed");
	RzIODesc *io_desc = rz_io_open_at(core->io, "malloc://0x200000", RZ_PERM_RWX, 0644, 0, NULL);
	mu_assert_notnull(io_desc, "io open failed");
	bool arch_configured = rz_core_arch_configure(core, "x86", 32, NULL, NULL, NULL);
	mu_assert_true(arch_configured, "rz_core_arch_configure failed");
	bool analysis_arch_set = rz_analysis_use(core->analysis, "x86");
	mu_assert_true(analysis_arch_set, "rz_analysis_use failed");
	bool analysis_bits_set = rz_analysis_set_bits(core->analysis, 32);
	mu_assert_true(analysis_bits_set, "rz_analysis_set_bits failed");
	rz_config_set_i(core->config, "scr.color", 0);
	rz_config_set_b(core->config, "asm.sub.names", true);
	rz_config_set_b(core->config, "asm.sub.rel", true);
	rz_config_set_i(core->config, "asm.sub.varmin", 0);

	ut8 code[] = { 0xa1, 0x20, 0x00, 0x10, 0x00 }; // mov eax, dword [0x100020]
	ut8 ptr[] = { 0x40, 0x00, 0x10, 0x00 }; // *(0x100020) = 0x100040
	rz_io_write_at(core->io, 0x100020, ptr, sizeof(ptr));

	rz_flag_space_set(core->flags, "symbols");
	rz_flag_set(core->flags, "aav.0x00100020", 0x100020, 4);
	rz_flag_set(core->flags, "obj.__stack_chk_guard", 0x100040, 4);

	RzPVector *vec = rz_pvector_new((RzPVectorFree)rz_analysis_disasm_text_free);
	mu_assert_notnull(vec, "rz_core_print_disasm vec not null");
	RzCoreDisasmOptions options = {
		.vec = vec,
		.cbytes = 1,
	};
	rz_core_print_disasm(core, 0, code, sizeof(code), sizeof(code), NULL, &options);

	size_t line_count = rz_pvector_len(vec);
	mu_assert_true(line_count >= 1, "rz_core_print_disasm should produce at least one line");
	RzAnalysisDisasmText *t = rz_pvector_at(vec, 0);
	mu_assert_notnull(t, "first disasm line");
	char *insn = rz_str_dup(t->text);
	mu_assert_notnull(insn, "instruction line copy");
	char *comment = strchr(insn, ';');
	if (comment) {
		*comment = '\0';
	}
	mu_assert_strcontains(insn, "obj.__stack_chk_guard", "aav.aav symbol should be resolved to preferred symbol");
	char *aav_symbol = strstr(insn, "aav.aav.");
	mu_assert_null(aav_symbol, "aav.aav symbol should not be present in instruction operand");
	free(insn);

	rz_core_free(core);
	rz_pvector_free(vec);
	mu_end;
}

bool test_rz_core_il_print_rzil() {
	RzCore *core = rz_core_new();
	rz_io_open_at(core->io, "malloc://0x100", RZ_PERM_RX, 0644, 0, NULL); // needed to get arrow info (is_valid_offset checks)
	rz_core_arch_configure(core, "x86", 64, NULL, NULL, NULL);
	rz_config_set(core->config, "scr.color", "1");
	ut8 buf[128];
	int len = rz_hex_str2bin("554889e5897dfcebf8", buf);
	RzPVector *vec = rz_pvector_new((RzPVectorFree)rz_analysis_disasm_text_free);
	RzCoreILPrintOptions options = { .cbytes = 1, .pretty = 0, .colorize = 1, .unicode = 1, .vec = vec };
	mu_assert_notnull(vec, "rz_core_il_print_rzil vec not null");
	rz_core_il_print_rzil(core, 0, buf, len, len, &options);

	mu_assert_eq(rz_pvector_len(vec), 4, "rz_core_il_print_rzil len");
	RzAnalysisDisasmText *t = rz_pvector_at(vec, 0);
	mu_assert_eq(t->offset, 0, "rz_core_il_print_rzil offset");
	mu_assert_eq(t->arrow, UT64_MAX, "rz_core_il_print_rzil arrow");
	mu_assert_streq_free(rz_str_trim_dup(t->text),
		"\x1B[36m0x0\x1B[0m \x1B[90m((\x1B[0m\x1B[31mfinal\x1B[0m \x1B[36m\xE2\x86\x90\x1B[0m \x1B[90m(\x1B[0m\x1B[31mrsp\x1B[0m \x1B[36m-\x1B[0m \x1B[33m0x8\xE2\x82\x86\xE2\x82\x84\x1B[0m\x1B[90m))\x1B[0m\n    \x1B[90m(\x1B[0m\x1B[36m\xEA\x9C\xB1\xE1\xB4\x9B\xE2\x82\x80\x1B[0m \x1B[90m(\x1B[0m\x1B[31mrbp\x1B[0m \x1B[36m\xE2\x89\x88\xE2\x82\x86\xE2\x82\x84\x1B[0m \x1B[36m\xE2\x8A\xA5\x1B[0m\x1B[90m)\x1B[0m \x1B[31mfinal\x1B[0m\x1B[90m)\x1B[0m \x1B[90m(\x1B[0m\x1B[31mrsp\x1B[0m \x1B[36m\xE2\x86\x90\x1B[0m \x1B[31mfinal\x1B[0m\x1B[90m))\x1B[0m",
		"rz_core_il_print_rzil text");

	t = rz_pvector_at(vec, 1);
	mu_assert_eq(t->offset, 1, "rz_core_il_print_rzil offset");
	mu_assert_eq(t->arrow, UT64_MAX, "rz_core_il_print_rzil arrow");
	mu_assert_streq_free(rz_str_trim_dup(t->text),
		"\x1B[36m0x1\x1B[0m \x1B[90m(\x1B[0m\x1B[31mrbp\x1B[0m \x1B[36m\xE2\x86\x90\x1B[0m \x1B[31mrsp\x1B[0m\x1B[90m)\x1B[0m",
		"rz_core_il_print_rzil text");

	t = rz_pvector_at(vec, 2);
	mu_assert_eq(t->offset, 4, "rz_core_il_print_rzil offset");
	mu_assert_eq(t->arrow, UT64_MAX, "rz_core_il_print_rzil arrow");
	mu_assert_streq_free(rz_str_trim_dup(t->text),
		"\x1B[36m0x4\x1B[0m \x1B[90m(\x1B[0m\x1B[36m\xEA\x9C\xB1\xE1\xB4\x9B\xE2\x82\x80\x1B[0m \x1B[90m(\x1B[0m\x1B[31mrdi\x1B[0m \x1B[36m\xE2\x89\x88\xE2\x82\x83\xE2\x82\x82\x1B[0m \x1B[36m\xE2\x8A\xA5\x1B[0m\x1B[90m)\x1B[0m \x1B[90m(\x1B[0m\x1B[31mrbp\x1B[0m \x1B[36m+\x1B[0m \x1B[33m0xfffffffffffffffc\xE2\x82\x86\xE2\x82\x84\x1B[0m\x1B[90m))\x1B[0m",
		"rz_core_il_print_rzil text");

	t = rz_pvector_at(vec, 3);
	mu_assert_eq(t->offset, 7, "rz_core_il_print_rzil offset");
	mu_assert_eq(t->arrow, 1, "rz_core_il_print_rzil arrow");
	mu_assert_streq_free(rz_str_trim_dup(t->text),
		"\x1B[36m0x7\x1B[0m \x1B[36m\xE2\x86\xB7\x1B[0m \x1B[90m(\x1B[0m\x1B[33m0x1\xE2\x82\x86\xE2\x82\x84\x1B[0m \x1B[36m\xE2\x89\x88\xE2\x82\x86\xE2\x82\x84\x1B[0m \x1B[36m\xE2\x8A\xA5\x1B[0m\x1B[90m)\x1B[0m",
		"rz_core_il_print_rzil text");

	rz_core_free(core);
	rz_pvector_free(vec);
	mu_end;
}

static bool test_analysis_read_cache() {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	mu_assert_notnull(rz_io_open_at(core->io, "malloc://2", RZ_PERM_RWX,
				  0644, 0x1000, NULL),
		"first mapping");
	mu_assert_notnull(rz_io_open_at(core->io, "malloc://2", RZ_PERM_RWX,
				  0644, 0x1004, NULL),
		"second mapping");
	const ut8 bytes[] = { 1, 2, 3, 4, 5, 6, 7, 8 };
	mu_assert_true(rz_io_write_at(core->io, 0x1000, bytes, 2), "write first map");
	mu_assert_true(rz_io_write_at(core->io, 0x1004, bytes + 4, 2), "write second map");
	rz_config_set_b(core->config, "io.cache", true);
	mu_assert_true(rz_io_write_at(core->io, 0x1002, bytes + 2, 2), "cache in map gap");
	mu_assert_true(rz_io_write_at(core->io, 0x1006, bytes + 6, 2), "cache after map");

	// RzIL instruction fetches must see cached patches, including unmapped bytes.
	RzAnalysisCallbacks *cb = rz_analysis_get_callbacks(core->analysis);
	ut8 actual[sizeof(bytes)] = { 0 };
	mu_assert_true(cb->read_at(core->analysis, 0x1000, actual, sizeof(actual)),
		"analysis read spanning maps and cache");
	mu_assert_memeq(actual, bytes, sizeof(bytes), "cached bytes across map boundaries");
	mu_assert_true(cb->read_at(core->analysis, 0x1006, actual, 2),
		"analysis read entirely in cache");
	mu_assert_memeq(actual, bytes + 6, 2, "unmapped cached bytes");
	rz_core_free(core);
	mu_end;
}

static bool test_dalvik_switch_offsets() {
	static const struct {
		ut8 opcode;
		ut64 addr;
		ut32 payload_offset;
		const char *payload;
		ut64 first_target;
		ut64 last_target;
		st64 first_key;
		st64 last_key;
	} cases[] = {
		{ 0x2b, 0x100000020, 0xfffffff0, "00010200ffffffffffffffff05000000",
			0x10000001e, 0x10000002a, -1, 0 },
		{ 0x2c, 0x100000020, 0xfffffff0, "00020200f6ffffffffffff7fffffffff05000000",
			0x10000001e, 0x10000002a, -10, ST32_MAX },
		{ 0x2b, 0x200000000, 0x80000000, "000102000000008000000080ffffff7f",
			0x100000000, 0x2fffffffe, ST32_MIN, ST32_MIN + 1 },
		{ 0x2c, 2, 0x7fffffff, "0002020000000080ffffff7f00000000ffffff7f",
			2, 0x100000000, ST32_MIN, ST32_MAX },
	};
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	rz_core_arch_configure(core, "dalvik", 32, NULL, NULL, NULL);
	mu_assert_notnull(rz_io_open_at(core->io, "malloc://32", RZ_PERM_RWX, 0644,
				  0x100000000, NULL),
		"payload mapping");
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		ut8 payload[32];
		int size = rz_hex_str2bin(cases[i].payload, payload);
		mu_assert_true(rz_io_write_at(core->io, 0x100000000, payload, size), "write payload");
		ut8 bytes[6] = { cases[i].opcode, 0 };
		rz_write_le32(bytes + 2, cases[i].payload_offset);
		RzAnalysisOp op;
		mu_assert_eq(rz_analysis_op(core->analysis, &op, cases[i].addr, bytes,
				     sizeof(bytes), RZ_ANALYSIS_OP_MASK_BASIC),
			6, "switch size");
		mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_SWITCH, "switch type");
		mu_assert_eq(op.fail, cases[i].addr + 6, "default fall-through");
		mu_assert_true(op.eob, "switch terminates its block");
		mu_assert_notnull(op.switch_op, "signed payload offset");
		mu_assert_eq(op.switch_op->min_val, (ut64)cases[i].first_key, "first key");
		mu_assert_eq(op.switch_op->max_val, (ut64)cases[i].last_key, "last key");
		mu_assert_eq(op.switch_op->def_val, op.fail, "default address");
		mu_assert_eq(rz_pvector_len(op.switch_op->cases), 2, "case count");
		RzAnalysisCaseOp *first = rz_pvector_at(op.switch_op->cases, 0);
		RzAnalysisCaseOp *last = rz_pvector_at(op.switch_op->cases, 1);
		mu_assert_eq(first->value, (ut64)cases[i].first_key, "first case value");
		mu_assert_eq(last->value, (ut64)cases[i].last_key, "last case value");
		mu_assert_eq(first->jump, cases[i].first_target, "first signed target");
		mu_assert_eq(last->jump, cases[i].last_target, "last signed target");
		rz_analysis_op_fini(&op);
	}
	rz_core_free(core);
	mu_end;
}

static bool test_dalvik_switch_payload_bounds() {
	static const struct {
		ut8 opcode;
		const char *payload;
	} cases[] = {
		{ 0x2b, "000102" },
		{ 0x2b, "0001010000000000" },
		{ 0x2b, "00010200ffffff7f0400000005000000" },
		{ 0x2b, "0001000000000000" },
		{ 0x2b, "000201000000000004000000" },
		{ 0x2c, "000201" },
		{ 0x2c, "00020200000000000100000004000000" },
		{ 0x2c, "00020000" },
		{ 0x2c, "000101000000000004000000" },
	};
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	rz_core_arch_configure(core, "dalvik", 32, NULL, NULL, NULL);
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		ut8 payload[32];
		int size = rz_hex_str2bin(cases[i].payload, payload);
		ut64 addr = 0x100 + i * 0x40;
		char uri[32];
		rz_strf(uri, "malloc://%d", size);
		mu_assert_notnull(rz_io_open_at(core->io, uri, RZ_PERM_RWX, 0644,
					  addr + 0x10, NULL),
			"short payload mapping");
		mu_assert_true(rz_io_write_at(core->io, addr + 0x10, payload, size), "write payload");
		ut8 bytes[] = { cases[i].opcode, 0, 8, 0, 0, 0 };
		RzAnalysisOp op;
		mu_assert_eq(rz_analysis_op(core->analysis, &op, addr, bytes, sizeof(bytes),
				     RZ_ANALYSIS_OP_MASK_BASIC),
			6, "switch size");
		mu_assert_null(op.switch_op, "no cases from invalid or empty payload");
		mu_assert_eq(op.fail, addr + 6, "default survives missing cases");
		rz_analysis_op_fini(&op);
	}
	// A payload may cross adjacent maps; only actual gaps should reject it.
	mu_assert_notnull(rz_io_open_at(core->io, "malloc://2", RZ_PERM_RWX,
				  0644, 0x1000, NULL),
		"payload first map");
	mu_assert_notnull(rz_io_open_at(core->io, "malloc://10", RZ_PERM_RWX,
				  0644, 0x1002, NULL),
		"payload second map");
	const ut8 payload[] = { 0, 1, 1, 0, 0, 0, 0, 0, 4, 0, 0, 0 };
	mu_assert_true(rz_io_write_at(core->io, 0x1000, payload, sizeof(payload)), "write split payload");
	const ut8 bytes[] = { 0x2b, 0, 8, 0, 0, 0 };
	RzAnalysisOp op;
	mu_assert_eq(rz_analysis_op(core->analysis, &op, 0xff0, bytes, sizeof(bytes),
			     RZ_ANALYSIS_OP_MASK_BASIC),
		6, "switch size");
	mu_assert_notnull(op.switch_op, "payload spanning adjacent maps");
	mu_assert_eq(rz_pvector_len(op.switch_op->cases), 1, "split payload case count");
	rz_analysis_op_fini(&op);
	// The same payload with its size in a gap: padding must not become a size.
	mu_assert_notnull(rz_io_open_at(core->io, "malloc://2", RZ_PERM_RWX,
				  0644, 0x2000, NULL),
		"payload before gap");
	mu_assert_notnull(rz_io_open_at(core->io, "malloc://8", RZ_PERM_RWX,
				  0644, 0x2004, NULL),
		"payload after gap");
	mu_assert_true(rz_io_write_at(core->io, 0x2000, payload, 2), "write ident");
	mu_assert_true(rz_io_write_at(core->io, 0x2004, payload + 4, 8), "write key and target");
	mu_assert_eq(rz_analysis_op(core->analysis, &op, 0x1ff0, bytes, sizeof(bytes),
			     RZ_ANALYSIS_OP_MASK_BASIC),
		6, "gapped switch size");
	mu_assert_null(op.switch_op, "payload with a gap");
	rz_analysis_op_fini(&op);
	// Cached edits inside mapped payloads remain visible to the counted read.
	rz_config_set_b(core->config, "io.cache", true);
	const ut8 target[] = { 5, 0, 0, 0 };
	mu_assert_true(rz_io_write_at(core->io, 0x1008, target, sizeof(target)), "cache target");
	mu_assert_eq(rz_analysis_op(core->analysis, &op, 0xff0, bytes, sizeof(bytes),
			     RZ_ANALYSIS_OP_MASK_BASIC),
		6, "cached switch size");
	mu_assert_notnull(op.switch_op, "cached payload");
	RzAnalysisCaseOp *caseop = rz_pvector_at(op.switch_op->cases, 0);
	mu_assert_eq(caseop->jump, 0xffa, "cached case target");
	rz_analysis_op_fini(&op);
	// Keep supporting clients that only supply an analysis read callback.
	rz_analysis_get_io_bind(core->analysis)->nread_at = NULL;
	mu_assert_eq(rz_analysis_op(core->analysis, &op, 0xff0, bytes, sizeof(bytes),
			     RZ_ANALYSIS_OP_MASK_BASIC),
		6, "callback switch size");
	mu_assert_notnull(op.switch_op, "callback payload");
	caseop = rz_pvector_at(op.switch_op->cases, 0);
	mu_assert_eq(caseop->jump, 0xffa, "callback case target");
	rz_analysis_op_fini(&op);
	rz_core_free(core);
	mu_end;
}

static bool test_dalvik_switch_blocks() {
	const ut64 base = 0x100000000;
	for (ut8 opcode = 0x2b; opcode <= 0x2c; opcode++) {
		RzCore *core = rz_core_new();
		mu_assert_notnull(core, "core");
		rz_core_arch_configure(core, "dalvik", 32, NULL, NULL, NULL);
		mu_assert_notnull(rz_io_open_at(core->io, "malloc://128", RZ_PERM_RWX,
					  0644, base, NULL),
			"method mapping");
		ut8 bytes[128] = { 0 };
		// Enter the switch after two case blocks, which share one of their targets.
		rz_hex_str2bin("280812100f0012200f00", bytes);
		rz_hex_str2bin("2b001000000012300f00", bytes + 0x10);
		bytes[0x10] = opcode;
		const char *payload = opcode == 0x2b
			? "00010300fffffffff9fffffffbfffffffbffffff"
			: "00020300ffffffff0000000001000000f9fffffffbfffffffbffffff";
		rz_hex_str2bin(payload, bytes + 0x30);
		mu_assert_true(rz_io_write_at(core->io, base, bytes, sizeof(bytes)), "write method");
		mu_assert_true(rz_core_analysis_fcn(core, base, UT64_MAX,
				       RZ_ANALYSIS_XREF_TYPE_NULL, 5),
			"analyze method");
		RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, base);
		mu_assert_notnull(fcn, "function");
		mu_assert_eq(rz_pvector_len(fcn->bbs), 5, "entry, switch, two cases and default");
		RzAnalysisBlock *block = rz_analysis_get_block_at(core->analysis, base + 0x10);
		mu_assert_notnull(block, "switch block");
		mu_assert_eq(block->size, 6, "switch ends the block");
		mu_assert_eq(block->fail, base + 0x16, "default successor");
		mu_assert_notnull(block->switch_op, "retained switch metadata");
		mu_assert_eq(rz_pvector_len(block->switch_op->cases), 3, "shared cases retained");
		const ut64 targets[] = { base + 2, base + 6, base + 0x16 };
		for (size_t i = 0; i < RZ_ARRAY_SIZE(targets); i++) {
			block = rz_analysis_get_block_at(core->analysis, targets[i]);
			mu_assert_notnull(block, "case/default block");
			mu_assert_true(rz_list_contains(block->fcns, fcn), "case belongs to function");
			mu_assert_eq(block->size, 4, "case includes its return");
			RzList *xrefs = rz_analysis_xrefs_get_to(core->analysis, targets[i]);
			mu_assert_notnull(xrefs, "case/default xrefs");
			mu_assert_eq(rz_list_length(xrefs), 1, "shared target has one xref");
			RzAnalysisXRef *xref = rz_list_get_n(xrefs, 0);
			mu_assert_eq(xref->from, base + 0x10, "xref originates at switch");
			mu_assert_eq(xref->type, RZ_ANALYSIS_XREF_TYPE_CODE, "code xref");
			rz_list_free(xrefs);
		}
		rz_core_free(core);
	}
	mu_end;
}

static bool test_alpha_branch_values(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "analysis");
	if (!rz_analysis_use(analysis, "alpha")) {
		rz_analysis_free(analysis);
		mu_ignore;
	}
	rz_analysis_set_bits(analysis, 64);

	const struct {
		ut8 bytes[4];
		const char *link;
	} cases[] = {
		{ { 0xfe, 0xff, 0x5f, 0xd3 }, "r26" }, // bsr $26
		{ { 0xfe, 0xff, 0x3f, 0xc0 }, "r1" }, // br $1
		{ { 0xfe, 0xff, 0xff, 0xc3 }, NULL }, // br $31
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzAnalysisOp op;
		mu_assert_eq(rz_analysis_op(analysis, &op, 0x100000000, cases[i].bytes, sizeof(cases[i].bytes), RZ_ANALYSIS_OP_MASK_VAL), sizeof(cases[i].bytes), "branch size");
		mu_assert_notnull(op.src[0], "branch target");
		mu_assert_eq(op.src[0]->type, RZ_ANALYSIS_VAL_IMM, "immediate target");
		mu_assert_eq(op.src[0]->imm, 0xfffffffc, "branch target address");
		if (cases[i].link) {
			mu_assert_notnull(op.dst, "link destination");
			mu_assert_notnull(op.dst->reg, "link register");
			mu_assert_streq(op.dst->reg->name, cases[i].link, "encoded link register");
			mu_assert_eq(op.dst->access, RZ_ANALYSIS_ACC_W, "link register access");
		} else {
			mu_assert_null(op.dst, "r31 discards the link");
		}
		rz_analysis_op_fini(&op);
	}
	rz_analysis_free(analysis);
	mu_end;
}

static bool test_dalvik_short_buffer_bounds(void) {
	RzAsm *a = rz_asm_new();
	mu_assert_notnull(a, "asm");
	mu_assert_true(rz_asm_use(a, "dalvik"), "dalvik asm");
	rz_asm_set_bits(a, 32);

	// 2-byte exact heap buffers for packed-switch (0x01), sparse-switch (0x02),
	// and fill-array-data (0x03) pseudo-opcodes must not read past len.
	const ut8 short_payloads[][2] = {
		{ 0x00, 0x01 },
		{ 0x00, 0x02 },
		{ 0x00, 0x03 },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(short_payloads); i++) {
		ut8 *buf = malloc(2);
		mu_assert_notnull(buf, "alloc 2-byte dalvik payload");
		memcpy(buf, short_payloads[i], 2);
		RzAsmOp aop = { 0 };
		int ret = rz_asm_disassemble(a, &aop, buf, 2);
		mu_assert_eq(ret, 0, "truncated dalvik payload must fail disassembly");
		mu_assert_streq(rz_asm_op_get_asm(&aop), "invalid", "truncated dalvik payload mnemonic");
		rz_asm_op_fini(&aop);
		free(buf);
	}

	// Valid packed-switch-payload (8 bytes, high bit set in first_key) and sparse-switch-payload (4 bytes).
	const ut8 valid_packed[8] = { 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x80 };
	RzAsmOp aop = { 0 };
	mu_assert_eq(rz_asm_disassemble(a, &aop, valid_packed, sizeof(valid_packed)), 8, "valid packed-switch-payload");
	rz_asm_op_fini(&aop);

	const ut8 valid_sparse[4] = { 0x00, 0x02, 0x02, 0x00 };
	mu_assert_eq(rz_asm_disassemble(a, &aop, valid_sparse, sizeof(valid_sparse)), 4, "valid sparse-switch-payload");
	rz_asm_op_fini(&aop);
	rz_asm_free(a);

	// 5-byte exact heap buffer on analysis_dalvik const ops (previously read data[2..5] when len > 4).
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "analysis");
	SWITCH_TO_ARCH_BITS("dalvik", 32);
#define DALVIK_SHORT_OP_BUF_SIZE 5
	const struct {
		ut8 bytes[DALVIK_SHORT_OP_BUF_SIZE];
		int expected_size;
	} five_byte_ops[] = {
		{ { 0x12, 0x10, 0x00, 0x00, 0x00 }, 2 }, // const/4 (sz=2)
		{ { 0x15, 0x00, 0x20, 0x41, 0x00 }, 4 }, // const/high16 (sz=4)
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(five_byte_ops); i++) {
		const size_t buf_size = sizeof(five_byte_ops[i].bytes);
		ut8 *buf = malloc(buf_size);
		mu_assert_notnull(buf, "alloc 5-byte dalvik op");
		memcpy(buf, five_byte_ops[i].bytes, buf_size);
		RzAnalysisOp op = { 0 };
		int sz = rz_analysis_op(analysis, &op, 0, buf, (int)buf_size, RZ_ANALYSIS_OP_MASK_BASIC);
		mu_assert_eq(sz, five_byte_ops[i].expected_size, "5-byte dalvik op decoded with expected size");
		mu_assert_eq(op.type, RZ_ANALYSIS_OP_TYPE_MOV, "5-byte dalvik op type");
		rz_analysis_op_fini(&op);
		free(buf);
	}
#undef DALVIK_SHORT_OP_BUF_SIZE
	rz_analysis_free(analysis);
	mu_end;
}

static bool test_8051_short_buffer_bounds(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "analysis");
	SWITCH_TO_ARCH_BITS("8051", 8);

	// 1-byte exact heap buffers for 2-byte and 3-byte 8051 opcodes with RZ_ANALYSIS_OP_MASK_IL.
	const ut8 truncated_1byte[] = {
		0x01, // ajmp (2)
		0x02, // ljmp (3)
		0x05, // inc direct (2)
		0x10, // jbc (3)
		0x12, // lcall (3)
		0x43, // orl direct, #imm (3)
		0x75, // mov direct, #imm (3)
		0x90, // mov dptr, #imm16 (3)
		0xb4, // cjne a, #imm, rel (3)
		0xc0, // push direct (2)
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(truncated_1byte); i++) {
		ut8 *buf = malloc(1);
		mu_assert_notnull(buf, "alloc 1-byte 8051 op");
		buf[0] = truncated_1byte[i];
		RzAnalysisOp op = { 0 };
		int sz = rz_analysis_op(analysis, &op, 0, buf, 1, RZ_ANALYSIS_OP_MASK_ALL);
		mu_assert_eq(sz, -1, "1-byte truncated 8051 op returns -1");
		mu_assert_null(op.il_op, "truncated 8051 op must not lift IL");
		rz_analysis_op_fini(&op);
		free(buf);
	}

	// 2-byte exact heap buffer for a 3-byte 8051 opcode (ljmp).
	ut8 *buf2 = malloc(2);
	mu_assert_notnull(buf2, "alloc 2-byte 8051 op");
	buf2[0] = 0x02;
	buf2[1] = 0x12;
	RzAnalysisOp op = { 0 };
	mu_assert_eq(rz_analysis_op(analysis, &op, 0, buf2, 2, RZ_ANALYSIS_OP_MASK_IL), -1, "2-byte ljmp returns -1");
	mu_assert_null(op.il_op, "2-byte ljmp has no IL");
	rz_analysis_op_fini(&op);
	free(buf2);

	// Undefined opcode 0xa5 must not lift IL or warn.
	ut8 *undef = malloc(1);
	mu_assert_notnull(undef, "alloc 1-byte undefined 8051 op");
	undef[0] = 0xa5;
	mu_assert_eq(rz_analysis_op(analysis, &op, 0, undef, 1, RZ_ANALYSIS_OP_MASK_IL), 0, "undefined 8051 op size");
	mu_assert_null(op.il_op, "undefined 8051 op has no IL");
	rz_analysis_op_fini(&op);
	free(undef);

	// Valid 3-byte ljmp still lifts IL cleanly.
	const ut8 valid_ljmp[3] = { 0x02, 0x12, 0x34 };
	mu_assert_eq(rz_analysis_op(analysis, &op, 0, valid_ljmp, sizeof(valid_ljmp), RZ_ANALYSIS_OP_MASK_IL), 3, "valid ljmp size");
	mu_assert_notnull(op.il_op, "valid ljmp lifts IL");
	rz_analysis_op_fini(&op);

	rz_analysis_free(analysis);
	mu_end;
}

static bool test_analysis_op_reuse_and_hint_fastpath(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "analysis");
	SWITCH_TO_ARCH_BITS("arm", 64);

	// Decode directly into an uninitialized stack RzAnalysisOp (tested under
	// -ftrivial-auto-var-init=pattern) and reuse across inline (<32B) and
	// heap-backed (>32B) ESIL expressions.
	const ut8 add_insn[4] = { 0x01, 0x04, 0x00, 0x91 }; // add x1, x0, 1
	const ut8 clz_insn[4] = { 0x00, 0x10, 0xc0, 0xda }; // clz x0, x0
	const ut8 ret_insn[4] = { 0xc0, 0x03, 0x5f, 0xd6 }; // ret
	RzAnalysisOp op;

	// 1. Short inline ESIL + MASK_HINT with empty addr_hints table
	int sz = rz_analysis_op(analysis, &op, 0x1000, add_insn, sizeof(add_insn), RZ_ANALYSIS_OP_MASK_ESIL | RZ_ANALYSIS_OP_MASK_HINT);
	mu_assert_eq(sz, 4, "add size");
	mu_assert_eq(op.addr, 0x1000, "add addr");
	mu_assert_null(op.esil.ptr, "short ESIL stays inline");
	mu_assert_streq(rz_strbuf_get(&op.esil), "1,x0,+,x1,=", "add esil");
	rz_analysis_op_fini(&op);

	// 2. Reuse for long heap-allocated ESIL (>32B)
	sz = rz_analysis_op(analysis, &op, 0x1004, clz_insn, sizeof(clz_insn), RZ_ANALYSIS_OP_MASK_ESIL | RZ_ANALYSIS_OP_MASK_HINT);
	mu_assert_eq(sz, 4, "clz size");
	mu_assert_notnull(op.esil.ptr, "long ESIL spills to heap");
	mu_assert_true(rz_strbuf_length(&op.esil) > 200, "clz esil len");
	rz_analysis_op_fini(&op);
	mu_assert_null(op.esil.ptr, "fini frees heap ESIL");

	// 3. Reuse with non-matching addr hint and matching addr hint
	rz_analysis_hint_set_val(analysis, 0x2000, 0x1234);
	sz = rz_analysis_op(analysis, &op, 0x1008, ret_insn, sizeof(ret_insn), RZ_ANALYSIS_OP_MASK_ESIL | RZ_ANALYSIS_OP_MASK_HINT);
	mu_assert_eq(sz, 4, "ret size");
	mu_assert_eq(op.val, UT64_MAX, "unrelated addr hint must not apply");
	mu_assert_streq(rz_strbuf_get(&op.esil), "lr,pc,=", "ret esil");
	rz_analysis_op_fini(&op);

	rz_analysis_hint_set_val(analysis, 0x1008, 0xdeadbeef);
	rz_analysis_hint_set_esil(analysis, 0x1008, "0,x0,=");
	sz = rz_analysis_op(analysis, &op, 0x1008, ret_insn, sizeof(ret_insn), RZ_ANALYSIS_OP_MASK_ESIL | RZ_ANALYSIS_OP_MASK_HINT);
	mu_assert_eq(sz, 4, "hinted ret size");
	mu_assert_eq(op.val, 0xdeadbeef, "matching addr hint val applied");
	mu_assert_streq(rz_strbuf_get(&op.esil), "0,x0,=", "matching addr hint esil applied");
	rz_analysis_op_fini(&op);

	// 4. Heap-allocated RzAnalysisOp free path
	RzAnalysisOp *hop = rz_analysis_op_new();
	mu_assert_notnull(hop, "op_new");
	mu_assert_eq(rz_analysis_op(analysis, hop, 0x100c, clz_insn, sizeof(clz_insn), RZ_ANALYSIS_OP_MASK_ALL), 4, "heap op decode");
	rz_analysis_op_free(hop);

	rz_analysis_free(analysis);
	mu_end;
}

static bool test_arm64_esil_formatting(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "analysis");
	SWITCH_TO_ARCH_BITS("arm", 64);

	static const struct {
		ut8 bytes[4];
		const char *esil;
	} cases[] = {
		{ { 0x01, 0x04, 0x00, 0x91 }, "1,x0,+,x1,=" }, // add x1, x0, 1
		{ { 0x01, 0x04, 0x00, 0xd1 }, "1,x0,-,x1,=" }, // sub x1, x0, 1
		{ { 0xe0, 0x03, 0x1f, 0xaa }, "xzr,xzr,|,x0,=" }, // mov x0, xzr
		{ { 0x01, 0x08, 0x02, 0x8b }, "2,x2,<<,x0,+,x1,=" }, // add x1, x0, x2, lsl 2
		{ { 0x01, 0x14, 0x02, 0xeb }, "5,x2,<<,x0,==,$z,zf,:=,63,$s,nf,:=,64,$b,!,cf,:=,63,$o,vf,:=" }, // subs x1, x0, x2, lsl 5
		{ { 0x01, 0x00, 0x02, 0xea }, "x2,x0,&,$z,zf,:=,63,$s,nf,:=,64,$b,!,cf,:=,63,$o,vf,:=" }, // ands x1, x0, x2
		{ { 0x01, 0x04, 0x40, 0xf9 }, "8,x0,+,DUP,tmp,=,[8],x1,=" }, // ldr x1, [x0, 8]
		{ { 0x01, 0x0c, 0x41, 0xf8 }, "16,x0,+,DUP,tmp,=,tmp,x0,=,[8],x1,=" }, // ldr x1, [x0, 0x10]!
		{ { 0x41, 0x68, 0x63, 0xf8 }, "x2,x3,+,[8],x1,=" }, // ldr x1, [x2, x3]
		{ { 0xfd, 0x7b, 0xbf, 0xa9 }, "16,sp,-=,fp,sp,=[8],lr,sp,8,+,=[8]" }, // stp fp, lr, [sp, -0x10]!
		{ { 0xfd, 0x7b, 0xc1, 0xa8 }, "sp,[8],fp,=,sp,8,+,[8],lr,=,16,sp,+=" }, // ldp fp, lr, [sp], 0x10
		{ { 0x20, 0x00, 0x00, 0x54 }, "zf,?{,4,pc,=,}" }, // b.eq 4
		{ { 0x40, 0x00, 0x00, 0xb4 }, "x0,!,?{,8,pc,=,}" }, // cbz x0, 8
		{ { 0x60, 0x00, 0x00, 0xb5 }, "x0,?{,12,pc,=,}" }, // cbnz x0, 0xc
		{ { 0x80, 0x00, 0x08, 0x36 }, "1,1,<<,w0,&,!,?{,16,pc,=,}" }, // tbz w0, 1, 0x10
		{ { 0xa0, 0x00, 0x08, 0x37 }, "1,1,<<,w0,&,?{,20,pc,=,}" }, // tbnz w0, 1, 0x14
		{ { 0x20, 0x04, 0x82, 0x9a }, "zf,?{,x1,}{,1,x2,+,},x0,=" }, // csinc x0, x1, x2, eq
		{ { 0x20, 0x14, 0x82, 0x9a }, "zf,!,?{,x1,}{,1,x2,+,},x0,=" }, // csinc x0, x1, x2, ne
		{ { 0x00, 0x32, 0x80, 0xd2 }, "400,x0,=" }, // mov x0, 0x190
		{ { 0x00, 0x32, 0xa0, 0xf2 }, "0xffffffff0000ffff,x0,&,26214400,|,x0,=" }, // movk x0, 0x190, lsl 16
		{ { 0x00, 0x32, 0x80, 0x92 }, "0,400,<<,-1,^,x0,=" }, // mov x0, -0x191
		{ { 0x00, 0x10, 0xc0, 0xda }, "x0,tmp,=,0,tmp,0xffffffff00000000,&,!,?{,32,tmp,<<=,32,+,},tmp,0xffff000000000000,&,!,?{,16,tmp,<<=,16,+,},tmp,0xff00000000000000,&,!,?{,8,tmp,<<=,8,+,},tmp,0xf000000000000000,&,!,?{,4,tmp,<<=,4,+,},tmp,0xc000000000000000,&,!,?{,2,tmp,<<=,2,+,},tmp,0x8000000000000000,&,!,?{,1,+,},x0,!,?{,64,x0,=,}{,x0,=,}" }, // clz x0, x0
		{ { 0x00, 0x0c, 0xc0, 0xda }, "56,0xff,x0,&,<<,tmp,=,48,0xff,8,x0,>>,&,<<,tmp,|=,40,0xff,16,x0,>>,&,<<,tmp,|=,32,0xff,24,x0,>>,&,<<,tmp,|=,24,0xff,32,x0,>>,&,<<,tmp,|=,16,0xff,40,x0,>>,&,<<,tmp,|=,8,0xff,48,x0,>>,&,<<,tmp,|=,0xff,56,x0,>>,&,tmp,|=,tmp,x0,=" }, // rev x0, x0
		{ { 0x00, 0x08, 0xc0, 0xda }, "24,0x000000ff000000ff,x0,&,<<,tmp,=,16,0x000000ff000000ff,8,x0,>>,&,<<,tmp,|=,8,0x000000ff000000ff,16,x0,>>,&,<<,tmp,|=,0x000000ff000000ff,24,x0,>>,&,tmp,|=,tmp,x0,=" }, // rev32 x0, x0
		{ { 0x00, 0x04, 0xc0, 0xda }, "8,0xff00ff00ff00ff00,x0,&,>>,tmp,=,8,0x00ff00ff00ff00ff,x0,&,<<,tmp,|=,tmp,x0,=" }, // rev16 x0, x0
		{ { 0x01, 0x00, 0x00, 0xd4 }, "0,$" }, // svc 0
		{ { 0xc0, 0x03, 0x5f, 0xd6 }, "lr,pc,=" }, // ret
		{ { 0x01, 0x00, 0x00, 0x94 }, "pc,lr,=,4,pc,=" }, // bl 4
		{ { 0x00, 0x00, 0x3f, 0xd6 }, "pc,lr,=,x0,pc,=" }, // blr x0
		{ { 0x20, 0x08, 0xc2, 0x9a }, "x2,x1,/,x0,=" }, // udiv x0, x1, x2
		{ { 0x20, 0x24, 0xc2, 0x9a }, "64,x2,%,x1,>>,x0,=" }, // lsr x0, x1, x2
		{ { 0x20, 0x28, 0xc2, 0x9a }, "64,x2,%,x1,>>>>,x0,=" }, // asr x0, x1, x2
		{ { 0x20, 0x2c, 0xc2, 0x9a }, "x2,x1,>>>,x0,=" }, // ror x0, x1, x2
		{ { 0x01, 0x00, 0x22, 0x8a }, "x2,0xffffffffffffffff,^,x0,&,x1,=" }, // bic x1, x0, x2
		{ { 0x01, 0x00, 0x02, 0xcb }, "x2,x0,-,x1,=" }, // sub x1, x0, x2
		{ { 0x01, 0x00, 0x02, 0x4b }, "w2,w0,-,w1,=" }, // sub w1, w0, w2
	};

	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzAnalysisOp op;
		int sz = rz_analysis_op(analysis, &op, 0, cases[i].bytes, sizeof(cases[i].bytes), RZ_ANALYSIS_OP_MASK_ESIL);
		mu_assert_eq(sz, 4, "arm64 op size");
		mu_assert_streq(rz_strbuf_get(&op.esil), cases[i].esil, "arm64 esil");
		rz_analysis_op_fini(&op);
	}

	// Verify RBIT >512B stack-buffer spill path produces the full expression.
	const ut8 rbit_insn[4] = { 0x00, 0x00, 0xc0, 0xda }; // rbit x0, x0
	RzAnalysisOp rbit_op;
	mu_assert_eq(rz_analysis_op(analysis, &rbit_op, 0, rbit_insn, sizeof(rbit_insn), RZ_ANALYSIS_OP_MASK_ESIL), 4, "rbit size");
	const char *rbit_esil = rz_strbuf_get(&rbit_op.esil);
	mu_assert_true(rz_str_startswith(rbit_esil, "0xffffffff00000000,0x20,"), "rbit esil prefix");
	mu_assert_true(rz_str_endswith(rbit_esil, ",x0,="), "rbit esil suffix");
	mu_assert_true(strlen(rbit_esil) > 2000, "rbit esil spills past inline stack buffer");
	rz_analysis_op_fini(&rbit_op);

	rz_analysis_free(analysis);
	mu_end;
}

static bool test_il_trace_lazy_vectors(void) {
	RzILTraceInstruction *ins = rz_analysis_il_trace_instruction_new(0x1000);
	mu_assert_notnull(ins, "trace instruction");
	mu_assert_eq(ins->addr, 0x1000, "trace addr");
	mu_assert_null(ins->write_reg_ops, "lazy write_reg_ops");
	mu_assert_null(ins->read_reg_ops, "lazy read_reg_ops");
	mu_assert_null(ins->write_mem_ops, "lazy write_mem_ops");
	mu_assert_null(ins->read_mem_ops, "lazy read_mem_ops");
	mu_assert_false(rz_analysis_il_reg_trace_contains(ins, "rax", RZ_IL_TRACE_OP_READ), "empty reg read contains");
	mu_assert_false(rz_analysis_il_reg_trace_contains(ins, "rax", RZ_IL_TRACE_OP_WRITE), "empty reg write contains");
	mu_assert_false(rz_analysis_il_mem_trace_contains(ins, 0x2000, RZ_IL_TRACE_OP_READ), "empty mem read contains");
	mu_assert_false(rz_analysis_il_mem_trace_contains(ins, 0x2000, RZ_IL_TRACE_OP_WRITE), "empty mem write contains");
	rz_analysis_il_trace_instruction_free(ins);

	ins = rz_analysis_il_trace_instruction_new(0x1004);
	mu_assert_notnull(ins, "trace instruction 2");
	RzILTraceRegOp *rread = RZ_NEW0(RzILTraceRegOp);
	rread->reg_name = "rdi";
	rread->behavior = RZ_IL_TRACE_OP_READ;
	rread->value = 0x42;
	mu_assert_true(rz_analysis_il_trace_add_reg(ins, rread), "add reg read");
	mu_assert_notnull(ins->read_reg_ops, "read_reg_ops allocated on first add");
	mu_assert_null(ins->write_reg_ops, "write_reg_ops remains NULL");
	mu_assert_eq(ins->stats, RZ_IL_TRACE_INS_HAS_REG_R, "reg read stat");

	// Duplicate reg read is rejected without owning the rejected op.
	RzILTraceRegOp dup_reg = { .reg_name = "rdi", .behavior = RZ_IL_TRACE_OP_READ, .value = 0x99 };
	mu_assert_false(rz_analysis_il_trace_add_reg(ins, &dup_reg), "duplicate reg read rejected");
	char rdi_copy[] = "rdi";
	RzILTraceRegOp *found_reg = rz_analysis_il_get_reg_op_trace(ins, rdi_copy, RZ_IL_TRACE_OP_READ);
	mu_assert_ptreq(found_reg, rread, "value-equal reg lookup matches");

	RzILTraceMemOp *mwrite = RZ_NEW0(RzILTraceMemOp);
	mwrite->addr = 0x3000;
	mwrite->behavior = RZ_IL_TRACE_OP_WRITE;
	mwrite->data_len = 4;
	mu_assert_true(rz_analysis_il_trace_add_mem(ins, mwrite), "add mem write");
	mu_assert_notnull(ins->write_mem_ops, "write_mem_ops allocated on first add");
	mu_assert_null(ins->read_mem_ops, "read_mem_ops remains NULL");
	mu_assert_eq(ins->stats, RZ_IL_TRACE_INS_HAS_REG_R | RZ_IL_TRACE_INS_HAS_MEM_W, "stats updated");
	mu_assert_ptreq(rz_analysis_il_get_mem_op_trace(ins, 0x3000, RZ_IL_TRACE_OP_WRITE), mwrite, "mem lookup matches");
	rz_analysis_il_trace_instruction_free(ins);
	mu_end;
}

static bool test_x86_zydis_semantic_prefixes(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "analysis");
	SWITCH_TO_ARCH_BITS("x86", 64);

	RzAnalysisOp op;
	// movdqu xmm1, xmmword [rsi + rbx - 0x10]: 0xF3 is a mandatory SSE2 opcode prefix, not REP.
	const ut8 movdqu_load[] = { 0xf3, 0x0f, 0x6f, 0x4c, 0x1e, 0xf0 };
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x1000, movdqu_load, sizeof(movdqu_load), RZ_ANALYSIS_OP_MASK_ESIL), 6, "movdqu load size");
	mu_assert_eq(op.prefix, 0, "movdqu load must not set REP prefix");
	mu_assert_null(strstr(rz_strbuf_get(&op.esil), "GOTO"), "movdqu load ESIL must not emit REP GOTO loop");
	rz_analysis_op_fini(&op);

	// movdqu xmmword [rdi], xmm0: mandatory 0xF3 store must not trigger REP MOVS ESIL.
	const ut8 movdqu_store[] = { 0xf3, 0x0f, 0x7f, 0x07 };
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x1000, movdqu_store, sizeof(movdqu_store), RZ_ANALYSIS_OP_MASK_ESIL), 4, "movdqu store size");
	mu_assert_eq(op.prefix, 0, "movdqu store must not set REP prefix");
	mu_assert_null(strstr(rz_strbuf_get(&op.esil), "GOTO"), "movdqu store ESIL must not emit REP GOTO loop");
	rz_analysis_op_fini(&op);

	// movsd xmm0, qword [rax]: mandatory 0xF2 SSE2 prefix must not set REPNE.
	const ut8 movsd_load[] = { 0xf2, 0x0f, 0x10, 0x00 };
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x1000, movsd_load, sizeof(movsd_load), RZ_ANALYSIS_OP_MASK_ESIL), 4, "movsd load size");
	mu_assert_eq(op.prefix, 0, "movsd load must not set REPNE prefix");
	rz_analysis_op_fini(&op);

	// lzcnt rax, rbx: mandatory 0xF3 prefix must not set REP.
	const ut8 lzcnt_rr[] = { 0xf3, 0x48, 0x0f, 0xbd, 0xc3 };
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x1000, lzcnt_rr, sizeof(lzcnt_rr), RZ_ANALYSIS_OP_MASK_ESIL), 5, "lzcnt size");
	mu_assert_eq(op.prefix, 0, "lzcnt must not set REP prefix");
	rz_analysis_op_fini(&op);

	// rep movsb: semantic REP prefix must be set and emit loop ESIL.
	const ut8 rep_movsb[] = { 0xf3, 0xa4 };
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x1000, rep_movsb, sizeof(rep_movsb), RZ_ANALYSIS_OP_MASK_ESIL), 2, "rep movsb size");
	mu_assert_eq(op.prefix, RZ_ANALYSIS_OP_PREFIX_REP, "rep movsb sets REP prefix");
	mu_assert_notnull(strstr(rz_strbuf_get(&op.esil), "GOTO"), "rep movsb ESIL emits loop");
	rz_analysis_op_fini(&op);

	// 66 f3 a5: rep movsw with operand-size prefix before 0xF3 must still set REP.
	const ut8 rep_movsw_66[] = { 0x66, 0xf3, 0xa5 };
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x1000, rep_movsw_66, sizeof(rep_movsw_66), RZ_ANALYSIS_OP_MASK_ESIL), 3, "66 rep movsw size");
	mu_assert_eq(op.prefix, RZ_ANALYSIS_OP_PREFIX_REP, "66 rep movsw sets REP prefix");
	rz_analysis_op_fini(&op);

	// repe cmpsb: semantic REPE maps to REP prefix.
	const ut8 repe_cmpsb[] = { 0xf3, 0xa6 };
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x1000, repe_cmpsb, sizeof(repe_cmpsb), RZ_ANALYSIS_OP_MASK_ESIL), 2, "repe cmpsb size");
	mu_assert_eq(op.prefix, RZ_ANALYSIS_OP_PREFIX_REP, "repe cmpsb sets REP prefix");
	rz_analysis_op_fini(&op);

	// repne scasb: semantic REPNE prefix must be set.
	const ut8 repne_scasb[] = { 0xf2, 0xae };
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x1000, repne_scasb, sizeof(repne_scasb), RZ_ANALYSIS_OP_MASK_ESIL), 2, "repne scasb size");
	mu_assert_eq(op.prefix, RZ_ANALYSIS_OP_PREFIX_REPNE, "repne scasb sets REPNE prefix");
	rz_analysis_op_fini(&op);

	// 66 f0 83 00 01: lock add word [rax], 1 with 0x66 before 0xF0 must set LOCK + THREAD family.
	const ut8 lock_add_66[] = { 0x66, 0xf0, 0x83, 0x00, 0x01 };
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0x1000, lock_add_66, sizeof(lock_add_66), RZ_ANALYSIS_OP_MASK_ESIL), 5, "66 lock add size");
	mu_assert_eq(op.prefix, RZ_ANALYSIS_OP_PREFIX_LOCK, "66 lock add sets LOCK prefix");
	mu_assert_eq(op.family, RZ_ANALYSIS_OP_FAMILY_THREAD, "66 lock add sets THREAD family");
	rz_analysis_op_fini(&op);

	rz_analysis_free(analysis);
	mu_end;
}

static bool test_analysis_optype_names(void) {
	const struct {
		int type;
		const char *name;
	} cases[] = {
		{ RZ_ANALYSIS_OP_TYPE_ABS, "abs" },
		{ RZ_ANALYSIS_OP_TYPE_BCNT, "bcnt" },
		{ RZ_ANALYSIS_OP_TYPE_REV, "rev" },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		mu_assert_streq(rz_analysis_optype_to_string(cases[i].type), cases[i].name, "operation type name");
		mu_assert_eq(rz_analysis_optype_from_string(cases[i].name), cases[i].type, "operation type round trip");
	}
	mu_end;
}

static bool test_rz_analysis_function_args_repeated(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "rz_analysis_new");
	SWITCH_TO_ARCH_BITS("x86", 64);
	mu_assert_true(rz_analysis_cc_set(analysis, "rax amd64(rdi, rsi, stack)"), "set amd64 cc");

	RzAnalysisFunction *fcn = rz_analysis_create_function(analysis, "f", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "create function");
	fcn->cc = "amd64";

	RzAnalysisVarStorage s0 = { 0 }, s1 = { 0 }, s2 = { 0 };
	rz_analysis_var_storage_init_reg(&s0, "rdi");
	rz_analysis_var_storage_init_reg(&s1, "rsi");
	rz_analysis_var_storage_init_stack(&s2, 8);
	mu_assert_notnull(rz_analysis_function_set_var(fcn, &s0, NULL, 8, "arg0"), "arg0");
	mu_assert_notnull(rz_analysis_function_set_var(fcn, &s1, NULL, 8, "arg1"), "arg1");
	mu_assert_notnull(rz_analysis_function_set_var(fcn, &s2, NULL, 8, "arg2"), "arg2");

	for (int iter = 0; iter < 3; iter++) {
		RzPVector *args = rz_analysis_function_args(analysis, fcn);
		mu_assert_notnull(args, "args vector");
		mu_assert_eq(rz_pvector_len(args), 3, "repeated calls keep arg count stable");
		mu_assert_eq(fcn->argnum, 3, "fcn->argnum stays bounded across calls");
		mu_assert_streq(((RzAnalysisVar *)rz_pvector_at(args, 0))->name, "arg0", "slot 0");
		mu_assert_streq(((RzAnalysisVar *)rz_pvector_at(args, 1))->name, "arg1", "slot 1");
		mu_assert_streq(((RzAnalysisVar *)rz_pvector_at(args, 2))->name, "arg2", "slot 2");
		rz_pvector_free(args);
	}

	// Sparse register arg (rsi at slot 1 with slot 0 absent) + stack arg must not clobber slot 1.
	RzAnalysisFunction *sparse = rz_analysis_create_function(analysis, "f_sparse", 0x2000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(sparse, "create sparse function");
	sparse->cc = "amd64";
	mu_assert_notnull(rz_analysis_function_set_var(sparse, &s1, NULL, 8, "arg2"), "sparse rsi arg");
	mu_assert_notnull(rz_analysis_function_set_var(sparse, &s2, NULL, 8, "arg_8h"), "sparse stack arg");
	for (int iter = 0; iter < 3; iter++) {
		RzPVector *args = rz_analysis_function_args(analysis, sparse);
		mu_assert_notnull(args, "sparse args vector");
		mu_assert_eq(rz_pvector_len(args), 3, "sparse args length");
		mu_assert_eq(sparse->argnum, 2, "sparse fcn->argnum");
		mu_assert_null(rz_pvector_at(args, 0), "sparse slot 0 NULL");
		mu_assert_streq(((RzAnalysisVar *)rz_pvector_at(args, 1))->name, "arg2", "sparse slot 1 preserved");
		mu_assert_streq(((RzAnalysisVar *)rz_pvector_at(args, 2))->name, "arg_8h", "sparse stack arg at slot 2");
		rz_pvector_free(args);
	}

	rz_analysis_free(analysis);
	mu_end;
}

static bool test_x86_zydis_reg_cache_and_lazy_fields(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "rz_analysis_new");
	SWITCH_TO_ARCH_BITS("x86", 64);

	// Without MASK_DISASM, mnemonic must stay NULL and unused src slots stay NULL
	RzAnalysisOp op;
	rz_analysis_op_init(&op);
	int len = rz_analysis_op(analysis, &op, 0, (const ut8 *)"\x48\x8b\x44\x0b\x04", 5, RZ_ANALYSIS_OP_MASK_VAL);
	mu_assert_eq(len, 5, "x64 mov len");
	mu_assert_null(op.mnemonic, "mnemonic skipped without MASK_DISASM");
	mu_assert_notnull(op.dst, "dst populated");
	mu_assert_notnull(op.src[0], "src[0] populated");
	mu_assert_null(op.src[1], "unused src[1] stays NULL");
	mu_assert_null(op.src[2], "unused src[2] stays NULL");
	RzReg *reg = rz_analysis_get_reg(analysis);
	mu_assert_notnull(reg, "rz_analysis_get_reg");
	mu_assert_ptreq(op.dst->reg, rz_reg_get(reg, "rax", -1), "x64 dst reg pointer");
	rz_analysis_op_fini(&op);

	// With MASK_DISASM, mnemonic is formatted
	rz_analysis_op_init(&op);
	len = rz_analysis_op(analysis, &op, 0, (const ut8 *)"\x48\x89\xd8", 3, RZ_ANALYSIS_OP_MASK_DISASM);
	mu_assert_eq(len, 3, "x64 mov reg len");
	mu_assert_streq(op.mnemonic, "mov rax, rbx", "mnemonic formatted with MASK_DISASM");
	rz_analysis_op_fini(&op);

	// Switching reg profile 64 -> 32 -> 64 must invalidate cached RzRegItem pointers
	SWITCH_TO_ARCH_BITS("x86", 32);
	rz_analysis_op_init(&op);
	len = rz_analysis_op(analysis, &op, 0, (const ut8 *)"\x8b\x44\x0b\x04", 4, RZ_ANALYSIS_OP_MASK_VAL);
	mu_assert_eq(len, 4, "x86-32 mov len");
	mu_assert_ptreq(op.dst->reg, rz_reg_get(reg, "eax", -1), "x86-32 dst reg pointer after profile switch");
	mu_assert_ptreq(op.src[0]->reg, rz_reg_get(reg, "ebx", -1), "x86-32 base reg pointer after profile switch");
	rz_analysis_op_fini(&op);

	SWITCH_TO_ARCH_BITS("x86", 64);
	rz_analysis_op_init(&op);
	len = rz_analysis_op(analysis, &op, 0, (const ut8 *)"\x48\x8b\x44\x0b\x04", 5, RZ_ANALYSIS_OP_MASK_VAL);
	mu_assert_eq(len, 5, "x64 mov len after switch back");
	mu_assert_ptreq(op.dst->reg, rz_reg_get(reg, "rax", -1), "x64 dst reg pointer after switch back");
	rz_analysis_op_fini(&op);

	// Reloading the reg profile in-place must invalidate cached RzRegItem pointers
	mu_assert_true(rz_analysis_set_reg_profile(analysis), "reload x64 reg profile");
	rz_analysis_op_init(&op);
	len = rz_analysis_op(analysis, &op, 0, (const ut8 *)"\x48\x8b\x44\x0b\x04", 5, RZ_ANALYSIS_OP_MASK_VAL);
	mu_assert_eq(len, 5, "x64 mov len after reg profile reload");
	mu_assert_ptreq(op.dst->reg, rz_reg_get(reg, "rax", -1), "x64 dst reg pointer matches reloaded RzReg");
	rz_analysis_op_fini(&op);

	rz_analysis_free(analysis);
	mu_end;
}

static bool test_rz_analysis_esil_trace_no_snapshot(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_core_arch_configure(core, "x86", 64, NULL, NULL, NULL);
	mu_assert_false(rz_core_esil_continue_back(core), "continue_back returns false before aei");
	rz_core_analysis_esil_reinit(core);
	RzAnalysisEsil *esil = rz_analysis_get_esil(core->analysis);
	mu_assert_notnull(esil, "esil initialized");
	RzAnalysisEsilTrace *no_stack_trace = rz_analysis_esil_trace_new_no_snapshot(esil);
	mu_assert_notnull(no_stack_trace, "no-snapshot trace works before aeim stack init");
	rz_analysis_esil_trace_free(no_stack_trace);
	rz_core_analysis_esil_init_mem(core, NULL, UT64_MAX, UT32_MAX);
	mu_assert_false(rz_core_esil_continue_back(core), "continue_back false without trace");
	rz_analysis_esil_trace_restore(esil, 0);

	RzAnalysisEsilTrace *trace = rz_analysis_esil_trace_new_no_snapshot(esil);
	mu_assert_notnull(trace, "no-snapshot trace created");
	mu_assert_notnull(trace->instructions, "instructions vector present");
	mu_assert_null(trace->registers, "registers map skipped");
	mu_assert_null(trace->memory, "memory map skipped");
	mu_assert_null(trace->stack_data, "stack snapshot skipped");

	esil->trace = trace;
	rz_analysis_esil_trace_op(esil, 0x1000, "0x42,rax,=");
	mu_assert_eq(rz_pvector_len(trace->instructions), 1, "instruction traced");
	mu_assert_eq(trace->idx, 1, "idx advanced after first op");
	mu_assert_eq(trace->end_idx, 1, "end_idx advanced after first op");
	RzILTraceInstruction *ins = rz_analysis_esil_get_instruction_trace(trace, 0);
	mu_assert_notnull(ins, "instruction trace entry");
	mu_assert_true(rz_analysis_il_reg_trace_contains(ins, "rax", true), "rax write recorded");

	// Memory writes and reads are still recorded in IL trace entries without a snapshot map.
	rz_analysis_esil_trace_op(esil, 0x1004, "0x11223344,rsp,=[4]");
	mu_assert_eq(rz_pvector_len(trace->instructions), 2, "memory write traced");
	ins = rz_analysis_esil_get_instruction_trace(trace, 1);
	mu_assert_notnull(ins, "memory write instruction trace entry");
	mu_assert_true(ins->stats & RZ_IL_TRACE_INS_HAS_MEM_W, "memory write flag recorded");

	// Restoring, stepping back, or continuing back on a no-snapshot trace must be a safe no-op
	// without modifying trace->idx so subsequent trace_op() calls still execute.
	rz_analysis_esil_trace_restore(esil, 0);
	mu_assert_eq(trace->idx, 2, "restore leaves idx unchanged on no-snapshot trace");
	mu_assert_eq(trace->end_idx, 2, "restore leaves end_idx unchanged on no-snapshot trace");
	mu_assert_eq(rz_core_esil_step_back(core), 0, "step_back returns 0 on no-snapshot trace");
	mu_assert_eq(trace->idx, 2, "step_back leaves idx unchanged on no-snapshot trace");
	mu_assert_false(rz_core_esil_continue_back(core), "continue_back returns false on no-snapshot trace");
	mu_assert_eq(trace->idx, 2, "continue_back leaves idx unchanged on no-snapshot trace");

	rz_analysis_esil_trace_op(esil, 0x1008, "0x99,rbx,=");
	mu_assert_eq(rz_pvector_len(trace->instructions), 3, "third op traced after restore no-op");
	mu_assert_eq(trace->idx, 3, "idx advanced after third op");
	mu_assert_eq(trace->end_idx, 3, "end_idx advanced after third op");
	ins = rz_analysis_esil_get_instruction_trace(trace, 2);
	mu_assert_notnull(ins, "third instruction trace entry");
	mu_assert_true(rz_analysis_il_reg_trace_contains(ins, "rbx", true), "rbx write recorded");

	rz_analysis_esil_trace_free(trace);
	esil->trace = NULL;

	rz_core_free(core);
	mu_end;
}

static bool test_rz_analysis_esil_trace_snapshot_and_continue_back(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_core_arch_configure(core, "x86", 64, NULL, NULL, NULL);
	rz_core_analysis_esil_reinit(core);
	rz_core_analysis_esil_init_mem(core, NULL, UT64_MAX, UT32_MAX);
	RzAnalysisEsil *esil = rz_analysis_get_esil(core->analysis);
	mu_assert_notnull(esil, "esil initialized");
	RzReg *reg = rz_analysis_get_reg(core->analysis);
	ut64 sp = rz_reg_getv(reg, "rsp");

	RzAnalysisEsilTrace *trace = rz_analysis_esil_trace_new(esil);
	mu_assert_notnull(trace, "snapshot trace created");
	mu_assert_notnull(trace->registers, "registers map present");
	mu_assert_notnull(trace->memory, "memory map present");
	mu_assert_notnull(trace->stack_data, "stack snapshot present");

	esil->trace = trace;
	rz_analysis_esil_trace_op(esil, 0x1000, "0x42,rax,=");
	rz_analysis_esil_trace_op(esil, 0x1004, "0x11223344,rsp,=[4]");
	mu_assert_eq(rz_reg_getv(reg, "rax"), 0x42, "rax updated by trace op");
	ut8 mem_buf[4] = { 0 };
	mu_assert_eq(rz_io_nread_at(core->io, sp, mem_buf, sizeof(mem_buf)), (int)sizeof(mem_buf), "read stack memory after trace op");
	mu_assert_eq(rz_read_le32(mem_buf), 0x11223344, "stack memory updated by trace op");

	mu_assert_true(rz_core_esil_continue_back(core), "continue_back succeeds on snapshot");
	mu_assert_eq(trace->idx, 0, "continue_back restores idx to 0");
	mu_assert_eq(rz_reg_getv(reg, "rax"), 0, "rax restored to initial value");
	mu_assert_eq(rz_io_nread_at(core->io, sp, mem_buf, sizeof(mem_buf)), (int)sizeof(mem_buf), "read stack memory after continue_back");
	mu_assert_eq(rz_read_le32(mem_buf), 0, "stack memory restored to initial value");

	// Forward restore replays recorded register and memory changes.
	rz_analysis_esil_trace_restore(esil, 2);
	mu_assert_eq(trace->idx, 2, "forward restore sets idx to 2");
	mu_assert_eq(rz_reg_getv(reg, "rax"), 0x42, "rax restored to step 2");
	mu_assert_eq(rz_io_nread_at(core->io, sp, mem_buf, sizeof(mem_buf)), (int)sizeof(mem_buf), "read stack memory after restore");
	mu_assert_eq(rz_read_le32(mem_buf), 0x11223344, "stack memory restored to step 2");

	rz_analysis_esil_trace_free(trace);
	esil->trace = NULL;

	// Verify add_reg_change handles NULL RzRegItem when PC alias is absent.
	const char *no_pc_profile = "=SP rsp\ngpr rax .64 0 0\ngpr rsp .64 8 0\n";
	mu_assert_true(rz_reg_set_profile_string(reg, no_pc_profile), "set profile without PC");
	trace = rz_analysis_esil_trace_new(esil);
	mu_assert_notnull(trace, "snapshot trace without PC alias");
	esil->trace = trace;
	rz_analysis_esil_trace_op(esil, 0x1000, "0x7,rax,=");
	mu_assert_eq(rz_reg_getv(reg, "rax"), 0x7, "rax written without PC alias");
	rz_analysis_esil_trace_free(trace);
	esil->trace = NULL;

	rz_core_free(core);
	mu_end;
}

static bool test_rz_core_analysis_type_match_stepping(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_core_arch_configure(core, "x86", 64, NULL, NULL, NULL);
	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	rz_type_db_init(typedb, TEST_BUILD_TYPES_DIR, "x86", 64, "linux");
	rz_core_analysis_cc_init_by_path(core, TEST_BUILD_TYPES_DIR, NULL);

	RzIOMap *map = NULL;
	RzIODesc *desc = rz_io_open_at(core->io, "malloc://0x300", RZ_PERM_RWX, 0, 0x1000, &map);
	mu_assert_notnull(desc, "open rwx malloc buffer");
	mu_assert_notnull(map, "io map created");

	// Caller at 0x1000..0x104b calling strncmp at 0x1100; string "hello" at 0x1200.
	static const char *caller_hex =
		"554889e54883ec30488d05f1010000488985f8ffffffb934120000"
		"48898df0ffffff48898de0ffffff488b4df04889ca4889d74089ce"
		"4089cae8c200000090909090488b55d8488902c9c3";
	ut8 code[128];
	int code_len = rz_hex_str2bin(caller_hex, code);
	mu_assert_eq(code_len, 0x4b, "caller code length");
	rz_io_write_at(core->io, 0x1000, code, code_len);
	const ut8 ret_op = 0xc3;
	rz_io_write_at(core->io, 0x1100, &ret_op, 1);
	rz_io_write_at(core->io, 0x1200, (const ut8 *)"hello", 6);
	rz_flag_set(core->flags, "str.hello", 0x1200, 6);

	rz_core_analysis_fcn(core, 0x1100, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisFunction *callee_at = rz_analysis_get_function_at(core->analysis, 0x1100);
	mu_assert_notnull(callee_at, "callee analyzed");
	mu_assert_true(rz_analysis_function_rename(callee_at, "strncmp"), "rename callee to strncmp");
	rz_core_analysis_fcn(core, 0x1000, UT64_MAX, RZ_ANALYSIS_XREF_TYPE_NULL, 1);
	RzAnalysisFunction *callee = rz_analysis_get_function_byname(core->analysis, "strncmp");
	mu_assert_notnull(callee, "callee renamed to strncmp");
	mu_assert_true(rz_type_func_exist(typedb, "strncmp"), "strncmp type loaded");
	mu_assert_notnull(rz_analysis_cc_func(core->analysis, "strncmp"), "strncmp cc loaded");
	RzAnalysisFunction *fcn = rz_analysis_get_function_at(core->analysis, 0x1000);
	mu_assert_notnull(fcn, "caller function analyzed");
	RzAnalysisBlock *bb = rz_analysis_get_block_at(core->analysis, 0x1000);
	mu_assert_notnull(bb, "caller basic block");

	rz_core_analysis_esil_reinit(core);
	rz_core_analysis_esil_init_mem(core, NULL, UT64_MAX, UT32_MAX);
	RzReg *reg = rz_analysis_get_reg(core->analysis);
	ut64 saved_rbp = rz_reg_getv(reg, "rbp");
	ut64 saved_rsp = rz_reg_getv(reg, "rsp");

	// Uninitialized stack registers trigger analysis_emul_init() early exit.
	rz_reg_setv(reg, "rbp", 0);
	rz_reg_setv(reg, "rsp", 0);
	rz_core_analysis_type_match(core, fcn, NULL);
	mu_assert_false(bb->traced, "block not traced when stack regs are zero");
	rz_reg_setv(reg, "rbp", saved_rbp);
	rz_reg_setv(reg, "rsp", saved_rsp);

	// exectrap on non-executable map returns false from type_match_esil_step().
	map->perm = RZ_PERM_R;
	rz_config_set_bool(core->config, "esil.exectrap", true);
	rz_core_analysis_type_match(core, fcn, NULL);
	mu_assert_false(bb->traced, "block not traced when exectrap rejects non-exec map");
	RzAnalysisEsil *esil = rz_analysis_get_esil(core->analysis);
	mu_assert_eq(esil->trap, RZ_ANALYSIS_TRAP_EXEC_ERR, "exectrap sets TRAP_EXEC_ERR");

	// Mark executable and test step_size < 1 with breakoninvalid=true and false.
	map->perm = RZ_PERM_RWX;
	rz_analysis_hint_set_size(core->analysis, 0x1000, (ut64)-1);
	rz_config_set_bool(core->config, "esil.breakoninvalid", true);
	rz_core_analysis_type_match(core, fcn, NULL);
	mu_assert_false(bb->traced, "block not traced when breakoninvalid aborts step_size < 1");

	rz_config_set_bool(core->config, "esil.breakoninvalid", false);
	rz_core_analysis_type_match(core, fcn, NULL);
	mu_assert_true(bb->traced, "block traced when breakoninvalid=false clamps step_size");
	rz_analysis_hint_unset_size(core->analysis, 0x1000);
	bb->traced = false;

	// Exercise get_src_regname_op edge cases on the post-call nop sled:
	// 32-bit reg without 64-bit alias, no-comma token, overlong (>=64) token, and empty ESIL.
	rz_analysis_hint_set_esil(core->analysis, 0x103e, "mxcr_mask,r10,=");
	rz_analysis_hint_set_esil(core->analysis, 0x103f, "r10");
	rz_analysis_hint_set_esil(core->analysis, 0x1040,
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,r10,=");

	// Run full type_match with exectrap=true on executable map.
	rz_core_analysis_type_match(core, fcn, NULL);
	mu_assert_true(bb->traced, "block traced on valid executable map");

	RzAnalysisVar *val_var = rz_analysis_function_get_stack_var_at(fcn, -0x28);
	mu_assert_notnull(val_var, "value-propagated stack variable exists");
	char *val_type = rz_type_as_string(typedb, val_var->type);
	mu_assert_streq(val_type, "const char *", "value propagation sets var_20h type");
	free(val_type);

	RzAnalysisVar *ptr_var = rz_analysis_function_get_stack_var_at(fcn, -0x30);
	mu_assert_notnull(ptr_var, "return-pointer stack variable exists");
	char *ptr_type = rz_type_as_string(typedb, ptr_var->type);
	mu_assert_streq(ptr_type, "int *", "return type pointer propagated to var_28h");
	free(ptr_type);

	rz_core_free(core);
	mu_end;
}

static bool test_rz_core_analysis_type_match_block_fcns_and_cache_eviction(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_core_arch_configure(core, "x86", 64, NULL, NULL, NULL);

	RzIODesc *desc = rz_io_open_at(core->io, "malloc://0x2200", RZ_PERM_RWX, 0, 0x10000, NULL);
	mu_assert_notnull(desc, "open malloc buffer");
	ut8 nops[0x2100];
	memset(nops, 0x90, sizeof(nops));
	// Put a short sequence at 0x10000 for multi-function overlap testing.
	static const ut8 seq[] = { 0xb8, 0x01, 0x00, 0x00, 0x00, 0x90, 0x90, 0xc3 };
	memcpy(nops, seq, sizeof(seq));
	rz_io_write_at(core->io, 0x10000, nops, sizeof(nops));
	rz_core_analysis_esil_reinit(core);
	rz_core_analysis_esil_init_mem(core, NULL, UT64_MAX, UT32_MAX);

	// Overlapping blocks owned by fcn_0 hit dedup in type_match_block_fcns_cb().
	RzAnalysisBlock *bb1 = rz_analysis_create_block(core->analysis, 0x10000, sizeof(seq));
	RzAnalysisBlock *bb2 = rz_analysis_create_block(core->analysis, 0x10005, 3);
	mu_assert_notnull(bb1, "bb1 created");
	mu_assert_notnull(bb2, "bb2 created");
	RzAnalysisFunction *fcns[9];
	fcns[0] = rz_analysis_create_function(core->analysis, "fcn_shared_0", 0x10000,
		RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcns[0], "primary shared function created");
	rz_analysis_function_add_block(fcns[0], bb1);
	rz_analysis_function_add_block(fcns[0], bb2);

	// Step once before overflow so overlapping blocks bb1 and bb2 deduplicate fcn_shared_0.
	rz_core_analysis_type_match(core, fcns[0], NULL);
	mu_assert_true(bb1->traced, "overlapping blocks traced for single function");

	for (size_t i = 1; i < RZ_ARRAY_SIZE(fcns); i++) {
		char name[32];
		snprintf(name, sizeof(name), "fcn_shared_%" PFMTSZu, i);
		fcns[i] = rz_analysis_create_function(core->analysis, name, 0x10000 + i,
			RZ_ANALYSIS_FCN_TYPE_FCN);
		mu_assert_notnull(fcns[i], "shared function created");
		rz_analysis_function_add_block(fcns[i], bb1);
	}
	rz_analysis_block_unref(bb1);
	rz_analysis_block_unref(bb2);

	// 9 functions sharing bb1 trigger fctx.overflow fallback to rz_analysis_get_functions_in().
	bb1->traced = false;
	rz_core_analysis_type_match(core, fcns[0], NULL);
	mu_assert_true(bb1->traced, "shared block traced across >8 functions");

	// Single block with > OP_CACHE_LIMIT (8192) instructions exercises op_cache reset.
	RzAnalysisFunction *big_fcn = rz_analysis_create_function(core->analysis, "fcn_big",
		0x10020, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(big_fcn, "big function created");
	RzAnalysisBlock *big_bb = rz_analysis_create_block(core->analysis, 0x10020, 8208);
	mu_assert_notnull(big_bb, "big block created");
	rz_analysis_function_add_block(big_fcn, big_bb);
	rz_analysis_block_unref(big_bb);

	rz_core_analysis_type_match(core, big_fcn, NULL);
	mu_assert_true(big_bb->traced, "big block traced past OP_CACHE_LIMIT");

	rz_core_free(core);
	mu_end;
}

static bool test_rz_core_analysis_type_match_mips_delay_and_pcalign(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_core_arch_configure(core, "mips", 32, NULL, NULL, NULL);
	rz_config_set_bool(core->config, "cfg.bigendian", false);
	mu_assert_eq(rz_analysis_get_pc_align(core->analysis), 4, "mips32 pc align is 4");

	RzIODesc *desc = rz_io_open_at(core->io, "malloc://0x100", RZ_PERM_RWX, 0, 0x1000, NULL);
	mu_assert_notnull(desc, "open mips malloc buffer");
	rz_core_analysis_esil_reinit(core);
	rz_core_analysis_esil_init_mem(core, NULL, UT64_MAX, UT32_MAX);

	// 0x1000: lw v0, 0(sp) (linear, delay=1); 0x1004: addiu v1, zero, 7 (non-empty delay slot)
	// 0x1008: lw v0, 0(sp) (linear, delay=1); 0x100c: nop (hinted empty delay slot)
	// 0x1010: lw v0, 0(sp) (linear, delay=1); 0x1014: jr ra (RET in delay slot -> trap)
	// 0x1020: lw v0, 0(sp) (linear, delay=1); 0x1024: nop (hinted size < 1 -> op2->size <= 0)
	// 0x10fc: lw v0, 0(sp) (delay slot at 0x1100 is unmapped -> op2 == NULL)
	ut8 buf[24];
	int len = rz_hex_str2bin("0000a28f070003240000a28f000000000000a28f0800e003", buf);
	mu_assert_eq(len, 24, "mips test bytes length");
	rz_io_write_at(core->io, 0x1000, buf, len);
	rz_io_write_at(core->io, 0x1020, buf + 8, 8);
	rz_io_write_at(core->io, 0x10fc, buf, 4);
	rz_analysis_hint_set_esil(core->analysis, 0x100c, "");
	rz_analysis_hint_set_size(core->analysis, 0x1024, (ut64)-1);

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "mips_delay",
		0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "mips function created");
	RzAnalysisBlock *bb_exec = rz_analysis_create_block(core->analysis, 0x1000, 16);
	RzAnalysisBlock *bb_trap = rz_analysis_create_block(core->analysis, 0x1010, 4);
	RzAnalysisBlock *bb_bad = rz_analysis_create_block(core->analysis, 0x1020, 4);
	RzAnalysisBlock *bb_edge = rz_analysis_create_block(core->analysis, 0x10fc, 4);
	mu_assert_notnull(bb_exec, "bb_exec created");
	mu_assert_notnull(bb_trap, "bb_trap created");
	mu_assert_notnull(bb_bad, "bb_bad created");
	mu_assert_notnull(bb_edge, "bb_edge created");
	rz_analysis_function_add_block(fcn, bb_exec);
	rz_analysis_function_add_block(fcn, bb_trap);
	rz_analysis_function_add_block(fcn, bb_bad);
	rz_analysis_function_add_block(fcn, bb_edge);
	rz_analysis_block_unref(bb_exec);
	rz_analysis_block_unref(bb_trap);
	rz_analysis_block_unref(bb_bad);
	rz_analysis_block_unref(bb_edge);

	rz_core_analysis_type_match(core, fcn, NULL);
	mu_assert_true(bb_exec->traced, "mips delay-slot block traced");
	mu_assert_true(bb_trap->traced, "mips branch-in-delay-slot block traced");
	mu_assert_true(bb_bad->traced, "mips invalid-size-delay-slot block traced");
	mu_assert_true(bb_edge->traced, "mips unmapped-delay-slot block traced");
	RzReg *reg = rz_analysis_get_reg(core->analysis);
	mu_assert_eq(rz_reg_getv(reg, "v1"), 7, "delay slot addiu executed");

	// Verify trap flag directly on the single-block branch-in-delay-slot case.
	RzAnalysisFunction *trap_fcn = rz_analysis_create_function(core->analysis, "mips_trap",
		0x1010, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(trap_fcn, "mips_trap function created");
	rz_analysis_function_add_block(trap_fcn, bb_trap);
	rz_core_analysis_type_match(core, trap_fcn, NULL);
	RzAnalysisEsil *esil = rz_analysis_get_esil(core->analysis);
	mu_assert_eq(esil->trap, RZ_ANALYSIS_TRAP_EXEC_ERR, "branch in delay slot traps");
	mu_assert_eq(esil->trap_code, 0x1010, "trap_code records delayed instruction address");

	rz_core_free(core);
	mu_end;
}

static int mock_asm_fini_calls = 0;

static bool mock_asm_init_ok(void **user) {
	*user = malloc(16);
	return *user != NULL;
}

static bool mock_asm_fini_ok(void *user) {
	mock_asm_fini_calls++;
	free(user);
	return true;
}

static bool mock_asm_init_fail(void **user) {
	(void)user;
	return false;
}

static RzAsmPlugin mock_asm_plugin_a = {
	.name = "mock_asm_a",
	.arch = "mock_arch",
	.desc = "Mock asm plugin A",
	.license = "LGPL3",
	.bits = 32,
	.init = mock_asm_init_ok,
	.fini = mock_asm_fini_ok,
};

static RzAsmPlugin mock_asm_plugin_b = {
	.name = "mock_asm_b",
	.arch = "mock_arch",
	.desc = "Mock asm plugin B",
	.license = "LGPL3",
	.bits = 32,
	.init = mock_asm_init_ok,
	.fini = mock_asm_fini_ok,
};

static RzAsmPlugin mock_asm_plugin_fail = {
	.name = "mock_asm_fail",
	.arch = "mock_arch_other",
	.desc = "Mock asm plugin init failure",
	.license = "LGPL3",
	.bits = 32,
	.init = mock_asm_init_fail,
};

static bool test_rz_asm_use_and_platforms(void) {
	mock_asm_fini_calls = 0;
	RzAsm *a = rz_asm_new();
	mu_assert_notnull(a, "rz_asm_new");
	mu_assert_true(rz_asm_plugin_add(a, &mock_asm_plugin_a), "add mock_asm_a");
	mu_assert_true(rz_asm_plugin_add(a, &mock_asm_plugin_b), "add mock_asm_b");
	mu_assert_true(rz_asm_plugin_add(a, &mock_asm_plugin_fail), "add mock_asm_fail");

	mu_assert_true(rz_asm_use(a, "mock_asm_a"), "use mock_asm_a");
	mu_assert_true(rz_asm_use(a, "mock_asm_a"), "re-use mock_asm_a fast path");
	mu_assert_eq(mock_asm_fini_calls, 0, "no fini on same-plugin re-use");

	// Switching to another plugin sharing the same arch must finalize the previous plugin.
	mu_assert_true(rz_asm_use(a, "mock_asm_b"), "switch to same-arch mock_asm_b");
	mu_assert_eq(mock_asm_fini_calls, 1, "mock_asm_a finalized on switch");

	// Failed init must finalize previous plugin and clear a->cur.
	mu_assert_false(rz_asm_use(a, "mock_asm_fail"), "failed plugin init returns false");
	mu_assert_eq(mock_asm_fini_calls, 2, "mock_asm_b finalized before failed init");
	mu_assert_null(rz_asm_plugin_current(a), "a->cur cleared after failed init");

	rz_asm_set_platforms(a, "test_platform");
	mu_assert_streq(rz_asm_get_platforms(a), "test_platform", "platforms getter");
	rz_asm_free(a);
	mu_end;
}

static bool test_chip8_short_buffer_bounds(void) {
	ut8 *buf = malloc(1);
	mu_assert_notnull(buf, "alloc 1-byte chip8 op");
	buf[0] = 0x12;

	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "analysis");
	SWITCH_TO_ARCH_BITS("chip8", 32);
	RzAnalysisOp op = { 0 };
	mu_assert_eq(rz_analysis_op(analysis, &op, 0, buf, 1, RZ_ANALYSIS_OP_MASK_BASIC), -1, "1-byte chip8 analysis returns -1");
	rz_analysis_op_fini(&op);
	rz_analysis_free(analysis);

	RzAsm *a = rz_asm_new();
	mu_assert_notnull(a, "asm");
	mu_assert_true(rz_asm_use(a, "chip8"), "chip8 asm");
	RzAsmOp aop = { 0 };
	mu_assert_eq(rz_asm_disassemble(a, &aop, buf, 1), 0, "1-byte chip8 disassemble fails");
	mu_assert_streq(rz_asm_op_get_asm(&aop), "invalid", "1-byte chip8 mnemonic");
	rz_asm_op_fini(&aop);
	rz_asm_free(a);

	free(buf);
	mu_end;
}

static bool test_xap_short_buffer_bounds(void) {
	ut8 *buf = malloc(1);
	mu_assert_notnull(buf, "alloc 1-byte xap op");
	buf[0] = 0x00;

	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "analysis");
	SWITCH_TO_ARCH_BITS("xap", 16);
	RzAnalysisOp op = { 0 };
	mu_assert_eq(rz_analysis_op(analysis, &op, 0, buf, 1, RZ_ANALYSIS_OP_MASK_BASIC), -1, "1-byte xap analysis returns -1");
	rz_analysis_op_fini(&op);
	rz_analysis_free(analysis);

	RzAsm *a = rz_asm_new();
	mu_assert_notnull(a, "asm");
	mu_assert_true(rz_asm_use(a, "xap"), "xap asm");
	RzAsmOp aop = { 0 };
	mu_assert_eq(rz_asm_disassemble(a, &aop, buf, 1), 0, "1-byte xap disassemble fails");
	mu_assert_streq(rz_asm_op_get_asm(&aop), "invalid", "1-byte xap mnemonic");
	rz_asm_op_fini(&aop);
	rz_asm_free(a);

	free(buf);
	mu_end;
}

static bool test_rz_analysis_op_access_mask(void) {
	RzAnalysis *analysis = rz_analysis_new(NULL);
	mu_assert_notnull(analysis, "analysis new");
	SWITCH_TO_ARCH_BITS("x86", 64);
	const ut8 insn[] = { 0x48, 0x8b, 0x44, 0x0b, 0x04 }; // mov rax, [rbx+rcx+4]
	RzAnalysisOp op = { 0 };

	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0, insn, sizeof(insn), RZ_ANALYSIS_OP_MASK_VAL), 5, "val op size");
	mu_assert_null(op.access, "RZ_ANALYSIS_OP_MASK_VAL alone skips x86 access vector");
	rz_analysis_op_fini(&op);

	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0, insn, sizeof(insn), RZ_ANALYSIS_OP_MASK_ACCESS), 5, "access op size");
	mu_assert_notnull(op.access, "RZ_ANALYSIS_OP_MASK_ACCESS populates x86 access vector");
	mu_assert_true(rz_list_length(op.access) > 0, "x86 access list non-empty");
	rz_analysis_op_fini(&op);

	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(analysis, &op, 0, insn, sizeof(insn), RZ_ANALYSIS_OP_MASK_VAL | RZ_ANALYSIS_OP_MASK_ACCESS), 5, "val+access op size");
	mu_assert_notnull(op.dst, "val+access populates dst");
	mu_assert_notnull(op.access, "val+access populates access vector");
	rz_analysis_op_fini(&op);

	rz_analysis_free(analysis);
	mu_end;
}

static bool test_x86_zydis_fast_esil_and_decode(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	mu_assert_true(rz_core_arch_configure(core, "x86", 64, NULL, NULL, NULL), "x86-64");

	const struct {
		const char *label;
		const ut8 bytes[8];
		size_t len;
		const char *expected_prefix;
		bool exact;
	} cases[] = {
		{ "mov eax, imm", { 0xb8, 0x34, 0x12, 0x00, 0x00 }, 5, "4660,rax,=", true },
		{ "mov r15d, imm", { 0x41, 0xbf, 0x01, 0x00, 0x00, 0x00 }, 6, "1,r15,=", true },
		{ "xor r8d, r8d", { 0x45, 0x31, 0xc0 }, 3, "r8d,r8,^,0xffffffff,&,r8,=", false },
		{ "and edx, 0xff", { 0x81, 0xe2, 0xff, 0x00, 0x00, 0x00 }, 6, "255,rdx,&,0xffffffff,&,rdx,=", false },
		{ "mov rax, [rbp-0x10]", { 0x48, 0x8b, 0x45, 0xf0 }, 4, "0x10,rbp,-,[8],rax,=", true },
		{ "mov [rax+rcx*4+0x20], rdx", { 0x48, 0x89, 0x54, 0x88, 0x20 }, 5, "rdx,0x20,rcx,4,*,rax,+,+,=[8]", true },
		{ "lea rax, [rbx+rdx*2-8]", { 0x48, 0x8d, 0x44, 0x53, 0xf8 }, 5, "0x8,rdx,2,*,rbx,+,-,rax,=", true },
		{ "rep movsb implicit ops", { 0xf3, 0xa4 }, 2, "rsi", false },
		{ "nop zero ops", { 0x90 }, 1, ",", true },
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzAnalysisOp op = { 0 };
		rz_analysis_op_init(&op);
		int sz = rz_analysis_op(core->analysis, &op, 0x1000, cases[i].bytes, cases[i].len, RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_ESIL);
		mu_assert_eq(sz, (int)cases[i].len, cases[i].label);
		const char *esil = rz_strbuf_get(&op.esil);
		if (cases[i].exact) {
			mu_assert_streq(esil, cases[i].expected_prefix, cases[i].label);
		} else {
			mu_assert(cases[i].label, strstr(esil, cases[i].expected_prefix) != NULL);
		}
		rz_analysis_op_fini(&op);
	}

	// 32-bit mode must not widen eax to rax.
	mu_assert_true(rz_core_arch_configure(core, "x86", 32, NULL, NULL, NULL), "x86-32");
	const ut8 mov_eax_1[] = { 0xb8, 0x01, 0x00, 0x00, 0x00 };
	RzAnalysisOp op = { 0 };
	rz_analysis_op_init(&op);
	mu_assert_eq(rz_analysis_op(core->analysis, &op, 0x1000, mov_eax_1, sizeof(mov_eax_1), RZ_ANALYSIS_OP_MASK_ESIL), 5, "mov eax, 1");
	mu_assert_streq(rz_strbuf_get(&op.esil), "1,eax,=", "32-bit mov keeps eax");
	rz_analysis_op_fini(&op);

	rz_core_free(core);
	mu_end;
}

static bool run_recursive_retype_case(const char *type_str) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "rz_core_new");
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);
	rz_config_set_b(core->config, "cfg.bigendian", false);
	RzTypeDB *typedb = rz_analysis_get_type_db(core->analysis);
	rz_type_db_init(typedb, TEST_BUILD_TYPES_DIR, "x86", 64, "linux");
	rz_core_analysis_cc_init_by_path(core, TEST_BUILD_TYPES_DIR, NULL);

	RzIODesc *desc = rz_io_open_at(core->io, "malloc://0x100", RZ_PERM_RWX, 0, 0x1000, NULL);
	mu_assert_notnull(desc, "open malloc buffer");
	static const ut8 code[] = {
		0x48,
		0x83,
		0xec,
		0x20, // 0x1000: sub rsp, 0x20
		0x48,
		0x89,
		0x7c,
		0x24,
		0x10, // 0x1004: mov qword [rsp + 0x10], rdi
		0x48,
		0x89,
		0xff, // 0x1009: mov rdi, rdi
		0xe8,
		0xef,
		0xff,
		0xff,
		0xff, // 0x100c: call 0x1000
		0x48,
		0x8b,
		0x7c,
		0x24,
		0x10, // 0x1011: mov rdi, qword [rsp + 0x10]
		0xe8,
		0x05,
		0x00,
		0x00,
		0x00, // 0x1016: call 0x1020
		0x48,
		0x83,
		0xc4,
		0x20, // 0x101b: add rsp, 0x20
		0xc3, // 0x101f: ret
	};
	const ut8 ret_op = 0xc3;
	rz_io_write_at(core->io, 0x1000, code, sizeof(code));
	rz_io_write_at(core->io, 0x1020, &ret_op, 1);

	RzAnalysisFunction *fcn = rz_analysis_create_function(core->analysis, "fcn_rec", 0x1000, RZ_ANALYSIS_FCN_TYPE_FCN);
	RzAnalysisFunction *sink = rz_analysis_create_function(core->analysis, "fcn_sink", 0x1020, RZ_ANALYSIS_FCN_TYPE_FCN);
	mu_assert_notnull(fcn, "create fcn_rec");
	mu_assert_notnull(sink, "create fcn_sink");
	rz_analysis_function_set_cc(core->analysis, fcn, "amd64");
	rz_analysis_function_set_cc(core->analysis, sink, "amd64");
	rz_flag_set(core->flags, "fcn_rec", 0x1000, 1);
	rz_flag_set(core->flags, "fcn_sink", 0x1020, 1);

	RzAnalysisBlock *bb = rz_analysis_create_block(core->analysis, 0x1000, sizeof(code));
	RzAnalysisBlock *sbb = rz_analysis_create_block(core->analysis, 0x1020, 1);
	mu_assert_notnull(bb, "create bb");
	mu_assert_notnull(sbb, "create sink bb");
	rz_analysis_function_add_block(fcn, bb);
	rz_analysis_function_add_block(sink, sbb);
	rz_analysis_block_unref(bb);
	rz_analysis_block_unref(sbb);

	RzType *rty = rz_type_parse_string_single(typedb->parser, type_str, NULL);
	mu_assert_notnull(rty, "parse rvar type");
	RzAnalysisVarStorage rstor = { 0 };
	rz_analysis_var_storage_init_reg(&rstor, "rdi");
	RzAnalysisVar *rvar = rz_analysis_function_set_var(fcn, &rstor, rty, 8, "arg1");
	rz_type_free(rty);
	mu_assert_notnull(rvar, "set rvar");

	RzAnalysisVarStorage lstor = { 0 };
	rz_analysis_var_storage_init_stack(&lstor, -0x18);
	RzAnalysisVar *lvar = rz_analysis_function_set_var(fcn, &lstor, NULL, 8, "var_18h");
	mu_assert_notnull(lvar, "set lvar");

	RzAnalysisVarStorage sstor = { 0 };
	rz_analysis_var_storage_init_reg(&sstor, "rdi");
	RzAnalysisVar *svar = rz_analysis_function_set_var(sink, &sstor, NULL, 8, "arg1");
	mu_assert_notnull(svar, "set sink var");

	rz_analysis_var_set_access(rvar, "rdi", 0x1004, RZ_ANALYSIS_VAR_ACCESS_TYPE_READ, 0);
	rz_analysis_var_set_access(lvar, "rsp", 0x1004, RZ_ANALYSIS_VAR_ACCESS_TYPE_WRITE, 0x10);
	rz_analysis_var_set_access(rvar, "rdi", 0x1009, RZ_ANALYSIS_VAR_ACCESS_TYPE_READ, 0);
	rz_analysis_var_set_access(lvar, "rsp", 0x1011, RZ_ANALYSIS_VAR_ACCESS_TYPE_READ, 0x10);
	mu_assert_ptreq(rz_analysis_var_get_dst_var(rvar), lvar, "rvar links to lvar");

	rz_core_analysis_esil_reinit(core);
	rz_core_analysis_esil_init_mem(core, NULL, UT64_MAX, UT32_MAX);
	rz_core_seek(core, 0x1000, true);
	rz_core_analysis_type_match(core, fcn, NULL);

	char *got = rz_type_as_string(typedb, lvar->type);
	mu_assert_streq(got, type_str, "lvar received valid propagated type on recursive self-call");
	free(got);

	RzType null_ident = { 0 };
	mu_assert_false(rz_type_is_default(typedb, &null_ident), "rz_type_is_default handles NULL identifier name");

	rz_core_free(core);
	return true;
}

static bool test_rz_core_analysis_type_match_recursive_retype_uaf(void) {
	mu_assert_true(run_recursive_retype_case("void *"), "void * recursive retype");
	mu_assert_true(run_recursive_retype_case("int32_t"), "int32_t recursive retype");
	mu_assert_true(run_recursive_retype_case("int64_t"), "int64_t default recursive retype");
	RzType invalid_kind = { .kind = (RzTypeKind)99 };
	mu_assert_null(rz_type_clone_shallow(&invalid_kind), "unknown RzTypeKind returns NULL");
	mu_end;
}

static bool test_esil_custom_push42(RzAnalysisEsil *esil) {
	return rz_analysis_esil_pushnum(esil, 42);
}

static bool test_esil_custom_push99(RzAnalysisEsil *esil) {
	return rz_analysis_esil_pushnum(esil, 99);
}

static bool test_esil_runword_and_reg_cache(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	rz_config_set(core->config, "asm.arch", "x86");
	rz_config_set_i(core->config, "asm.bits", 64);

	RzAnalysis *a = core->analysis;
	RzEsilConfig cfg;
	rz_esil_config_init(&cfg);
	RzAnalysisEsil *esil = rz_analysis_esil_new(&cfg);
	mu_assert_notnull(esil, "esil");
	mu_assert_true(rz_analysis_esil_setup(esil, a, core), "esil setup");

	// Single-char ops (=, +), multi-char ops (+=), skip blocks (}{ / }), and reg cache hits.
	mu_assert_true(rz_analysis_esil_parse(esil, ","), "parse empty comma");
	mu_assert_true(rz_analysis_esil_parse(esil, "10,rax,=,5,rax,+=,0,?{,1,rax,=,}{,2,rax,+=,}"), "parse basic esil");
	ut64 val = 0;
	mu_assert_true(rz_analysis_esil_reg_read(esil, "rax", &val, NULL), "read rax");
	mu_assert_eq(val, 17, "rax == 17");

	// Custom lowercase multi-char op and custom single-char ASCII op, plus overwrite.
	mu_assert_true(rz_analysis_esil_set_op(esil, "myop", test_esil_custom_push42, 1, 0, RZ_ANALYSIS_ESIL_OP_TYPE_CUSTOM), "set myop");
	mu_assert_true(rz_analysis_esil_set_op(esil, "q", test_esil_custom_push42, 1, 0, RZ_ANALYSIS_ESIL_OP_TYPE_CUSTOM), "set q");
	mu_assert_true(rz_analysis_esil_parse(esil, "myop,rbx,=,q,rcx,="), "parse custom ops");
	mu_assert_true(rz_analysis_esil_reg_read(esil, "rbx", &val, NULL), "read rbx");
	mu_assert_eq(val, 42, "rbx == 42");
	mu_assert_true(rz_analysis_esil_reg_read(esil, "rcx", &val, NULL), "read rcx");
	mu_assert_eq(val, 42, "rcx == 42");
	mu_assert_true(rz_analysis_esil_set_op(esil, "q", test_esil_custom_push99, 1, 0, RZ_ANALYSIS_ESIL_OP_TYPE_CUSTOM), "overwrite q");
	mu_assert_true(rz_analysis_esil_parse(esil, "q,rcx,="), "parse overwritten q");
	mu_assert_true(rz_analysis_esil_reg_read(esil, "rcx", &val, NULL), "read rcx after overwrite");
	mu_assert_eq(val, 99, "rcx == 99");

	// Negative hit and >= 16-char register name bypass.
	mu_assert_eq(rz_analysis_esil_get_parm_type(esil, "no_such_reg"), RZ_ANALYSIS_ESIL_PARM_INVALID, "invalid short reg");
	mu_assert_eq(rz_analysis_esil_get_parm_type(esil, "no_such_reg"), RZ_ANALYSIS_ESIL_PARM_INVALID, "cached invalid short reg");
	mu_assert_eq(rz_analysis_esil_get_parm_type(esil, "very_long_missing_register_name"), RZ_ANALYSIS_ESIL_PARM_INVALID, "invalid long reg");

	// Profile reload must invalidate reg_cache (rax absent in minimal custom profile).
	const char *tiny_prof = "=PC r0\n=SP r1\ngpr r0 .32 0 0\ngpr r1 .32 4 0\ngpr very_long_reg_name_01 .32 8 0\n";
	mu_assert_true(rz_reg_set_profile_string(rz_analysis_get_reg(a), tiny_prof), "load tiny profile");
	mu_assert_eq(rz_analysis_esil_get_parm_type(esil, "rax"), RZ_ANALYSIS_ESIL_PARM_INVALID, "rax invalidated after profile reload");
	mu_assert_eq(rz_analysis_esil_get_parm_type(esil, "r0"), RZ_ANALYSIS_ESIL_PARM_REG, "r0 valid after profile reload");
	mu_assert_eq(rz_analysis_esil_get_parm_type(esil, "very_long_reg_name_01"), RZ_ANALYSIS_ESIL_PARM_REG, "long reg valid via uncached fallback");

	rz_analysis_esil_free(esil);
	rz_core_free(core);
	mu_end;
}

static bool test_arm_cs_lazy_src_dst_and_alias(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	rz_config_set(core->config, "asm.arch", "arm");
	rz_config_set_i(core->config, "asm.bits", 64);
	RzAnalysis *a = core->analysis;
	RzAnalysisOp op = { 0 };

	// nop (1f 20 03 d5) and ret (c0 03 5f d6) must not allocate unused src/dst values.
	const ut8 nop64[] = { 0x1f, 0x20, 0x03, 0xd5 };
	mu_assert_eq(rz_analysis_op(a, &op, 0x1000, nop64, sizeof(nop64), RZ_ANALYSIS_OP_MASK_VAL), 4, "decode nop");
	mu_assert_null(op.dst, "nop dst is NULL");
	mu_assert_null(op.src[0], "nop src[0] is NULL");
	mu_assert_null(op.src[1], "nop src[1] is NULL");
	mu_assert_null(op.src[2], "nop src[2] is NULL");
	rz_analysis_op_fini(&op);

	// movz x0, #1 (20 00 80 d2) has 2 operands (dst and src[0]) on both Capstone 5 and 6.
	const ut8 mov64[] = { 0x20, 0x00, 0x80, 0xd2 };
	mu_assert_eq(rz_analysis_op(a, &op, 0x1004, mov64, sizeof(mov64), RZ_ANALYSIS_OP_MASK_VAL), 4, "decode mov");
	mu_assert_notnull(op.dst, "mov dst populated");
	mu_assert_notnull(op.src[0], "mov src[0] populated");
	mu_assert_null(op.src[1], "mov src[1] is NULL");
	mu_assert_null(op.src[2], "mov src[2] is NULL");
	rz_analysis_op_fini(&op);

	// str x0, [sp] (e0 03 00 f9) populates dst (mem) and src[0] (reg) only.
	const ut8 str64[] = { 0xe0, 0x03, 0x00, 0xf9 };
	mu_assert_eq(rz_analysis_op(a, &op, 0x1008, str64, sizeof(str64), RZ_ANALYSIS_OP_MASK_VAL), 4, "decode str");
	mu_assert_notnull(op.dst, "str dst populated");
	mu_assert_eq(op.dst->type, RZ_ANALYSIS_VAL_MEM, "str dst is mem");
	mu_assert_notnull(op.src[0], "str src[0] populated");
	mu_assert_null(op.src[1], "str src[1] is NULL");
	rz_analysis_op_fini(&op);

	// mov x29, sp (fd 03 00 91): non-disasm decode keeps the same reg name and ESIL as disasm decode.
	const ut8 movfp[] = { 0xfd, 0x03, 0x00, 0x91 };
	RzAnalysisOp op_dis = { 0 };
	mu_assert_eq(rz_analysis_op(a, &op, 0x100c, movfp, sizeof(movfp), RZ_ANALYSIS_OP_MASK_VAL | RZ_ANALYSIS_OP_MASK_ESIL), 4, "decode mov fp nodisasm");
	mu_assert_eq(rz_analysis_op(a, &op_dis, 0x100c, movfp, sizeof(movfp), RZ_ANALYSIS_OP_MASK_VAL | RZ_ANALYSIS_OP_MASK_ESIL | RZ_ANALYSIS_OP_MASK_DISASM), 4, "decode mov fp disasm");
	mu_assert_true(op.dst && op.dst->reg && op_dis.dst && op_dis.dst->reg, "dst reg resolved");
	mu_assert_streq(op.dst->reg->name, op_dis.dst->reg->name, "dst reg name matches with and without MASK_DISASM");
	mu_assert_streq(rz_strbuf_get(&op.esil), rz_strbuf_get(&op_dis.esil), "ESIL matches with and without MASK_DISASM");
	mu_assert_notnull(op_dis.mnemonic, "mnemonic populated with MASK_DISASM");
	mu_assert_true(strstr(op_dis.mnemonic, "x29") != NULL || strstr(op_dis.mnemonic, "fp") != NULL, "mnemonic formats frame pointer");
	rz_analysis_op_fini(&op);
	rz_analysis_op_fini(&op_dis);

	rz_core_free(core);
	mu_end;
}

static bool test_arm_cs_syntax_real_parity(void) {
	RzCore *core = rz_core_new();
	mu_assert_notnull(core, "core");
	rz_config_set(core->config, "asm.arch", "arm");
	rz_config_set_i(core->config, "asm.bits", 64);
	RzAnalysis *a = core->analysis;

	const ut8 cases[][4] = {
		{ 0x1f, 0x20, 0x03, 0xd5 }, // nop
		{ 0xff, 0x20, 0x03, 0xd5 }, // xpaclri (hint #0x07)
		{ 0x3f, 0x23, 0x03, 0xd5 }, // paciasp (hint #0x19)
		{ 0xff, 0x23, 0x03, 0xd5 }, // autibsp (hint #0x1f)
		{ 0xff, 0x24, 0x03, 0xd5 }, // pacm (hint #0x27, not in system hint list)
		{ 0x1f, 0x25, 0x03, 0xd5 }, // chkfeat (hint #0x28, not in system hint list)
		{ 0x1f, 0x04, 0x00, 0xb1 }, // cmn x0, #1
		{ 0x20, 0x04, 0x00, 0xb1 }, // adds x0, x1, #1
		{ 0x1f, 0x04, 0x00, 0x71 }, // cmp w0, #1
		{ 0x1f, 0x04, 0x00, 0xf1 }, // cmp x0, #1
		{ 0xff, 0x03, 0x01, 0xeb }, // cmp xzr, x1
		{ 0x20, 0x04, 0x00, 0xf1 }, // subs x0, x1, #1
		{ 0x1f, 0x00, 0x01, 0xea }, // tst x0, x1
		{ 0x20, 0x00, 0x40, 0xf2 }, // ands x0, x1, #1
		{ 0x08, 0x01, 0x1e, 0x33 }, // bfm/bfi
		{ 0x20, 0x2c, 0x44, 0xd3 }, // ubfx x0, x1, #4, #8
		{ 0x20, 0x2c, 0x44, 0x93 }, // sbfx x0, x1, #4, #8
		{ 0x20, 0xf0, 0x7d, 0xd3 }, // lsl x0, x1, #3
		{ 0x20, 0xfc, 0x43, 0xd3 }, // lsr x0, x1, #3
		{ 0x20, 0xfc, 0x43, 0x93 }, // asr x0, x1, #3
		{ 0xe0, 0x07, 0x9f, 0x9a }, // cset x0, ne
		{ 0x20, 0x04, 0x81, 0x9a }, // cinc x0, x1, ne
		{ 0xe0, 0xe7, 0x9f, 0x9a }, // csinc x0, xzr, xzr, al
		{ 0xfd, 0x03, 0x00, 0x91 }, // mov x29, sp
		{ 0x20, 0x1c, 0xa1, 0x4e }, // mov v0.16b, v1.16b
	};
	for (size_t i = 0; i < RZ_ARRAY_SIZE(cases); i++) {
		RzAnalysisOp op_basic = { 0 };
		RzAnalysisOp op_esil = { 0 };
		RzAnalysisOp op_dis = { 0 };
		ut64 addr = 0x2000 + i * 4;
		mu_assert_eq(rz_analysis_op(a, &op_basic, addr, cases[i], 4, RZ_ANALYSIS_OP_MASK_BASIC | RZ_ANALYSIS_OP_MASK_VAL), 4, "decode basic");
		mu_assert_eq(rz_analysis_op(a, &op_esil, addr, cases[i], 4, RZ_ANALYSIS_OP_MASK_ESIL | RZ_ANALYSIS_OP_MASK_VAL), 4, "decode esil");
		mu_assert_eq(rz_analysis_op(a, &op_dis, addr, cases[i], 4, RZ_ANALYSIS_OP_MASK_DISASM | RZ_ANALYSIS_OP_MASK_ESIL | RZ_ANALYSIS_OP_MASK_VAL), 4, "decode disasm");
		mu_assert_eq(op_basic.type, op_dis.type, "basic type matches disasm");
		mu_assert_eq(op_basic.family, op_dis.family, "basic family matches disasm");
		mu_assert_eq(op_basic.val, op_dis.val, "basic val matches disasm");
		mu_assert_eq(op_esil.type, op_dis.type, "esil type matches disasm");
		mu_assert_streq(rz_strbuf_get(&op_esil.esil), rz_strbuf_get(&op_dis.esil), "esil string matches disasm");
		rz_analysis_op_fini(&op_basic);
		rz_analysis_op_fini(&op_esil);
		rz_analysis_op_fini(&op_dis);
	}

	// Big-endian paciasp (d5 03 23 3f) must match with and without MASK_DISASM.
	rz_config_set_b(core->config, "cfg.bigendian", true);
	const ut8 paciasp_be[] = { 0xd5, 0x03, 0x23, 0x3f };
	RzAnalysisOp op_be = { 0 };
	RzAnalysisOp op_be_dis = { 0 };
	mu_assert_eq(rz_analysis_op(a, &op_be, 0x3000, paciasp_be, 4, RZ_ANALYSIS_OP_MASK_BASIC), 4, "decode be paciasp");
	mu_assert_eq(rz_analysis_op(a, &op_be_dis, 0x3000, paciasp_be, 4, RZ_ANALYSIS_OP_MASK_DISASM), 4, "decode be paciasp disasm");
	mu_assert_eq(op_be.type, op_be_dis.type, "be paciasp type matches");
	mu_assert_eq(op_be.family, op_be_dis.family, "be paciasp family matches");
	rz_analysis_op_fini(&op_be);
	rz_analysis_op_fini(&op_be_dis);

	rz_core_free(core);
	mu_end;
}

int all_tests() {
	mu_run_test(test_rz_core_analysis_type_match_recursive_retype_uaf);
	mu_run_test(test_esil_runword_and_reg_cache);
	mu_run_test(test_arm_cs_lazy_src_dst_and_alias);
	mu_run_test(test_arm_cs_syntax_real_parity);
	mu_run_test(test_x86_zydis_semantic_prefixes);
	mu_run_test(test_analysis_optype_names);
	mu_run_test(test_rz_analysis_op_access_mask);
	mu_run_test(test_analysis_op_reuse_and_hint_fastpath);
	mu_run_test(test_arm64_esil_formatting);
	mu_run_test(test_il_trace_lazy_vectors);
	mu_run_test(test_analysis_read_cache);
	mu_run_test(test_dalvik_switch_offsets);
	mu_run_test(test_dalvik_switch_payload_bounds);
	mu_run_test(test_dalvik_switch_blocks);
	mu_run_test(test_dalvik_short_buffer_bounds);
	mu_run_test(test_8051_short_buffer_bounds);
	mu_run_test(test_chip8_short_buffer_bounds);
	mu_run_test(test_xap_short_buffer_bounds);
	mu_run_test(test_rz_analysis_op_val);
	mu_run_test(test_alpha_branch_values);
	mu_run_test(test_rz_core_analysis_bytes);
	mu_run_test(test_rz_core_analysis_bytes_respect_buffer_len);
	mu_run_test(test_rz_core_analysis_bytes_short_tail);
	mu_run_test(test_rz_core_analysis_bytes_from_io);
	mu_run_test(test_rz_core_print_disasm);
	mu_run_test(test_disasm_borrowed_prefix);
	mu_run_test(test_counted_refline_range);
	mu_run_test(test_wasm_op_input_size);
	mu_run_test(test_avr_op_input_size);
	mu_run_test(test_rz_core_print_disasm_resolve_aav_symbols);
	mu_run_test(test_rz_core_il_print_rzil);
	mu_run_test(test_rz_analysis_function_args_repeated);
	mu_run_test(test_x86_zydis_reg_cache_and_lazy_fields);
	mu_run_test(test_rz_analysis_esil_trace_no_snapshot);
	mu_run_test(test_rz_analysis_esil_trace_snapshot_and_continue_back);
	mu_run_test(test_rz_core_analysis_type_match_stepping);
	mu_run_test(test_rz_core_analysis_type_match_block_fcns_and_cache_eviction);
	mu_run_test(test_rz_core_analysis_type_match_mips_delay_and_pcalign);
	mu_run_test(test_rz_asm_use_and_platforms);
	mu_run_test(test_x86_zydis_fast_esil_and_decode);
	return tests_passed != tests_run;
}

mu_main(all_tests)
