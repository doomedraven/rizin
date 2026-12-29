// SPDX-FileCopyrightText: 2023 Riccardo Schirone <sirmy15@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_crypto.h>
#include <rz_util/rz_punycode.h>
#include <rz_crypto/rz_chacha20.h>
#include <rz_crypto/rz_salsa20.h>
#include <rz_crypto/rz_xxtea.h>
#include "minunit.h"

bool test_use(void) {
	RzCrypto *cry = rz_crypto_new();
	rz_crypto_use(cry, "xor");
	rz_crypto_set_key(cry, (ut8 *)"ABCD", 4, 0, RZ_CRYPTO_DIR_ENCRYPT);
	rz_crypto_final(cry, (ut8 *)"ABCD", 4);
	mu_assert_memeq(rz_crypto_get_output(cry, NULL), (ut8 *)"\x00\x00\x00\x00", 4, "xor same msg is 0");
	rz_crypto_free(cry);
	mu_end;
}

bool test_multi_use(void) {
	RzCrypto *cry = rz_crypto_new();
	rz_crypto_use(cry, "xor");
	rz_crypto_set_key(cry, (ut8 *)"ABCD", 4, 0, RZ_CRYPTO_DIR_ENCRYPT);
	rz_crypto_final(cry, (ut8 *)"ABCD", 4);
	rz_crypto_reset(cry);
	rz_crypto_use(cry, "xor");
	rz_crypto_set_key(cry, (ut8 *)"ABCD", 4, 0, RZ_CRYPTO_DIR_DECRYPT);
	rz_crypto_update(cry, (ut8 *)"\x00\x00\x00\x00", 4);
	mu_assert_memeq(rz_crypto_get_output(cry, NULL), (ut8 *)"ABCD", 4, "xor with 0 is msg");
	rz_crypto_free(cry);
	mu_end;
}

bool test_base16_decrypt_unterminated(void) {
	// The input is not NUL-terminated and is followed by more hex digits.
	// Only the first 4 bytes must be decoded.
	const char data[] = "41424344454647484950";
	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "base16"), "use base16");
	mu_assert_true(rz_crypto_set_key(cry, NULL, 0, 0, RZ_CRYPTO_DIR_DECRYPT), "set key");
	mu_assert_true(rz_crypto_update(cry, (const ut8 *)data, 4), "update");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, 2, "only 4 hex digits decoded");
	mu_assert_memeq(out, (const ut8 *)"AB", 2, "decoded bytes");
	rz_crypto_free(cry);
	mu_end;
}

bool test_base16_decrypt_odd(void) {
	// 47 nibbles: 24 decoded bytes, followed by the NUL terminator.
	char data[48];
	memset(data, '4', 47);
	data[47] = '\0';
	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "base16"), "use base16");
	mu_assert_true(rz_crypto_set_key(cry, NULL, 0, 0, RZ_CRYPTO_DIR_DECRYPT), "set key");
	mu_assert_true(rz_crypto_update(cry, (const ut8 *)data, 47), "update");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, 24, "odd nibble count padded");
	mu_assert_eq(out[23], 0x40, "last byte padded with a 0 nibble");
	rz_crypto_free(cry);
	mu_end;
}

bool test_base64_decrypt_single_pad(void) {
	// 1-byte heap buffer containing '=' must not under-read buf[-1].
	ut8 *data = malloc(1);
	mu_assert_notnull(data, "alloc");
	if (!data) {
		return false;
	}
	data[0] = '=';
	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "base64"), "use base64");
	mu_assert_true(rz_crypto_set_key(cry, NULL, 0, 0, RZ_CRYPTO_DIR_DECRYPT), "set key");
	mu_assert_true(rz_crypto_update(cry, data, 1), "update");
	mu_assert_true(rz_crypto_update(cry, (const ut8 *)"YQ==", 4), "update 2-pad");
	mu_assert_true(rz_crypto_update(cry, (const ut8 *)"YWI=", 4), "update 1-pad");
	mu_assert_true(rz_crypto_update(cry, (const ut8 *)"YWJj", 4), "update 0-pad");
	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "base16"), "use base16 encrypt");
	mu_assert_true(rz_crypto_set_key(cry, NULL, 0, 0, RZ_CRYPTO_DIR_ENCRYPT), "set encrypt");
	mu_assert_true(rz_crypto_update(cry, (const ut8 *)"AB", 2), "base16 encrypt");
	rz_crypto_free(cry);
	free(data);
	mu_end;
}

bool test_base91_bounds(void) {
	// base91 encode/decode with 32 KiB input must not overflow fixed INSIZE buffer.
	const int big_len = 32768;
	ut8 *big_in = malloc(big_len);
	mu_assert_notnull(big_in, "alloc base91 input");
	for (int i = 0; i < big_len; i++) {
		big_in[i] = (ut8)((i * 37) ^ 0xa5);
	}
	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "base91"), "use base91");
	mu_assert_true(rz_crypto_set_key(cry, NULL, 0, 0, RZ_CRYPTO_DIR_ENCRYPT), "set base91 enc key");
	mu_assert_false(rz_crypto_update(cry, big_in, 0), "base91 rejects len < 1");
	mu_assert_true(rz_crypto_final(cry, big_in, big_len), "base91 encode 32 KiB");
	int b91_len = 0;
	const ut8 *b91_out = rz_crypto_get_output(cry, &b91_len);
	mu_assert_notnull(b91_out, "base91 output");
	mu_assert_true(b91_len > big_len, "base91 output larger than 32 KiB");
	ut8 *b91_copy = malloc(b91_len);
	mu_assert_notnull(b91_copy, "copy base91 encoded output");
	memcpy(b91_copy, b91_out, b91_len);

	// Round-trip decode the 32 KiB payload.
	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "base91"), "use base91 dec");
	mu_assert_true(rz_crypto_set_key(cry, NULL, 0, 0, RZ_CRYPTO_DIR_DECRYPT), "set base91 dec key");
	mu_assert_true(rz_crypto_final(cry, b91_copy, b91_len), "base91 decode 32 KiB");
	int dec_len = 0;
	const ut8 *dec_out = rz_crypto_get_output(cry, &dec_len);
	mu_assert_notnull(dec_out, "base91 decoded output");
	mu_assert_eq(dec_len, big_len, "base91 decoded length matches");
	mu_assert_memeq(dec_out, big_in, big_len, "base91 32 KiB round-trip matches");

	// Invalid direction fails cleanly.
	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "base91"), "use base91 invalid dir");
	mu_assert_true(rz_crypto_set_key(cry, NULL, 0, 0, 99), "set invalid dir");
	mu_assert_false(rz_crypto_update(cry, big_in, 4), "base91 rejects invalid dir");

	free(b91_copy);
	free(big_in);
	rz_crypto_free(cry);
	mu_end;
}

bool test_rc2_bounds(void) {
	// rc2 encrypt on non-multiple-of-8 input pads output and preserves embedded NUL ciphertext bytes.
	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "rc2"), "use rc2");
	mu_assert_true(rz_crypto_set_key(cry, (const ut8 *)"12345678", 8, 0, RZ_CRYPTO_DIR_ENCRYPT), "set rc2 key");
	mu_assert_false(rz_crypto_update(cry, (const ut8 *)"A", 0), "rc2 rejects len < 1");
	mu_assert_true(rz_crypto_final(cry, (const ut8 *)"A", 1), "rc2 encrypt 1 byte");
	int rc2_len = 0;
	const ut8 *rc2_out = rz_crypto_get_output(cry, &rc2_len);
	mu_assert_notnull(rc2_out, "rc2 output");
	mu_assert_eq(rc2_len, 8, "rc2 output padded to 8-byte block");

	// Multi-block RC2 round-trip exercising ciphertext containing embedded 0x00 bytes (memcpy vs strncpy).
	ut8 rc2_plain[512];
	for (size_t i = 0; i < sizeof(rc2_plain); i++) {
		rc2_plain[i] = (ut8)(i ^ 0x5a);
	}
	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "rc2"), "use rc2 round-trip enc");
	mu_assert_true(rz_crypto_set_key(cry, (const ut8 *)"12345678", 8, 0, RZ_CRYPTO_DIR_ENCRYPT), "set rc2 enc key");
	mu_assert_true(rz_crypto_final(cry, rc2_plain, sizeof(rc2_plain)), "rc2 encrypt 512 bytes");
	int rc2_ct_len = 0;
	const ut8 *rc2_ct = rz_crypto_get_output(cry, &rc2_ct_len);
	mu_assert_notnull(rc2_ct, "rc2 ct");
	mu_assert_eq(rc2_ct_len, (int)sizeof(rc2_plain), "rc2 ct len");
	mu_assert_notnull(memchr(rc2_ct, 0, (size_t)rc2_ct_len), "rc2 ciphertext contains embedded NUL byte");
	ut8 rc2_ct_copy[512];
	memcpy(rc2_ct_copy, rc2_ct, sizeof(rc2_ct_copy));
	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "rc2"), "use rc2 round-trip dec");
	mu_assert_true(rz_crypto_set_key(cry, (const ut8 *)"12345678", 8, 0, RZ_CRYPTO_DIR_DECRYPT), "set rc2 dec key");
	mu_assert_true(rz_crypto_final(cry, rc2_ct_copy, sizeof(rc2_ct_copy)), "rc2 decrypt 512 bytes");
	int rc2_pt_len = 0;
	const ut8 *rc2_pt = rz_crypto_get_output(cry, &rc2_pt_len);
	mu_assert_notnull(rc2_pt, "rc2 pt");
	mu_assert_eq(rc2_pt_len, (int)sizeof(rc2_plain), "rc2 pt len");
	mu_assert_memeq(rc2_pt, rc2_plain, sizeof(rc2_plain), "rc2 round-trip matches plaintext across NUL bytes");
	rz_crypto_free(cry);
	mu_end;
}

bool test_aes_cbc_short_input_iv(void) {
	// aes-cbc decrypt on short (< 16 bytes) 1-byte heap buffer must update ctx->iv from
	// padded ibuf ({ 'A', 0x08, 0, ... }), never reading past buf.
	static const ut8 key16[16] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
	static const ut8 blk2[16] = { 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 1, 2, 3, 4, 5, 6, 7, 8 };
	static const ut8 expected_iv2[16] = { 'A', 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };

	ut8 *short_in = malloc(1);
	mu_assert_notnull(short_in, "alloc 1-byte aes-cbc buf");
	short_in[0] = 'A';

	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "aes-cbc"), "use aes-cbc");
	mu_assert_true(rz_crypto_set_key(cry, key16, sizeof(key16), 0, RZ_CRYPTO_DIR_DECRYPT), "set aes-cbc key");
	mu_assert_true(rz_crypto_set_iv(cry, key16, sizeof(key16)), "set aes-cbc iv");
	mu_assert_true(rz_crypto_update(cry, short_in, 1), "aes-cbc decrypt 1 byte");
	free(short_in);
	mu_assert_true(rz_crypto_final(cry, blk2, sizeof(blk2)), "aes-cbc decrypt chained block 2");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_notnull(out, "aes-cbc chained output");
	mu_assert_eq(out_len, 32, "aes-cbc two-block output length");

	// Decrypt blk2 independently using the expected zero+0x08-padded IV from block 1.
	RzCrypto *ref = rz_crypto_new();
	mu_assert_true(rz_crypto_use(ref, "aes-cbc"), "use ref aes-cbc");
	mu_assert_true(rz_crypto_set_key(ref, key16, sizeof(key16), 0, RZ_CRYPTO_DIR_DECRYPT), "set ref key");
	mu_assert_true(rz_crypto_set_iv(ref, expected_iv2, sizeof(expected_iv2)), "set ref iv");
	mu_assert_true(rz_crypto_final(ref, blk2, sizeof(blk2)), "ref decrypt blk2");
	int ref_len = 0;
	const ut8 *ref_out = rz_crypto_get_output(ref, &ref_len);
	mu_assert_notnull(ref_out, "ref output");
	mu_assert_eq(ref_len, 16, "ref output length");
	mu_assert_memeq(out + 16, ref_out, 16, "block 2 IV chaining matches padded ibuf");

	rz_crypto_free(ref);
	rz_crypto_free(cry);
	mu_end;
}

bool test_punycode_bounds(void) {
	// punycode crypto plugin must return false cleanly when rz_punycode_decode returns NULL.
	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "punycode"), "use punycode");
	mu_assert_true(rz_crypto_set_key(cry, NULL, 0, 0, RZ_CRYPTO_DIR_DECRYPT), "set punycode dec dir");
	mu_assert_false(rz_crypto_final(cry, (const ut8 *)"z", 1), "punycode plugin rejects truncated input without NULL append");
	rz_crypto_free(cry);

	// Direct punycode decode on truncated varint and encode on 6 high codepoints.
	int dstlen = 0;
	mu_assert_null(rz_punycode_decode("za", 1, &dstlen), "truncated punycode prefix rejected");
	char *one_byte = malloc(1);
	mu_assert_notnull(one_byte, "alloc 1-byte punycode buf");
	one_byte[0] = 'z';
	mu_assert_null(rz_punycode_decode(one_byte, 1, &dstlen), "1-byte heap truncated punycode rejected");
	free(one_byte);
	static const ut8 high_utf8[] = {
		0xf4,
		0x8f,
		0xbf,
		0xbf,
		0xf3,
		0xbf,
		0xbf,
		0xbf,
		0xf2,
		0xbf,
		0xbf,
		0xbf,
		0xf1,
		0xbf,
		0xbf,
		0xbf,
		0xf1,
		0x80,
		0x80,
		0x80,
		0xf0,
		0x90,
		0x80,
		0x80,
	};
	char *enc = rz_punycode_encode(high_utf8, sizeof(high_utf8), &dstlen);
	mu_assert_notnull(enc, "punycode encode high codepoints");
	mu_assert_true(dstlen > 22, "punycode encode exceeds legacy 2*len+10 sizing");
	mu_assert_eq(enc[dstlen], '\0', "punycode encode NUL-terminated");
	int dec_len = 0;
	char *dec = rz_punycode_decode(enc, dstlen, &dec_len);
	mu_assert_notnull(dec, "punycode round-trip decode");
	mu_assert_eq(dec_len, (int)sizeof(high_utf8), "punycode round-trip length");
	mu_assert_memeq((const ut8 *)dec, high_utf8, sizeof(high_utf8), "punycode round-trip matches");
	free(dec);
	free(enc);
	mu_end;
}

bool test_crypto_shift_ub_ciphers(void) {
	RzCrypto *cry = rz_crypto_new();
	mu_assert_notnull(cry, "rz_crypto_new");

	// Serpent-ECB 128-bit (previously hit signed 1 << 31 UB in serpent_keyschedule / apply_IP)
	const ut8 serpent_key[16] = {
		0xbf, 0xbf, 0xbf, 0xbf, 0xbf, 0xbf, 0xbf, 0xbf,
		0xbf, 0xbf, 0xbf, 0xbf, 0xbf, 0xbf, 0xbf, 0xbf
	};
	const ut8 serpent_exp[16] = {
		0xaf, 0x39, 0x61, 0x4e, 0x74, 0x7b, 0x93, 0x31,
		0xc3, 0x8b, 0x79, 0x7f, 0x52, 0x7e, 0xbe, 0xa6
	};
	mu_assert_true(rz_crypto_use(cry, "serpent-ecb"), "use serpent-ecb");
	mu_assert_true(rz_crypto_set_key(cry, serpent_key, sizeof(serpent_key), 0, RZ_CRYPTO_DIR_ENCRYPT), "serpent key");
	mu_assert_true(rz_crypto_update(cry, serpent_key, sizeof(serpent_key)), "serpent update");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, 16, "serpent output len");
	mu_assert_memeq(out, serpent_exp, 16, "serpent-ecb encrypt matches test vector");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "serpent-ecb"), "use serpent-ecb decrypt");
	mu_assert_true(rz_crypto_set_key(cry, serpent_key, sizeof(serpent_key), 0, RZ_CRYPTO_DIR_DECRYPT), "serpent decrypt key");
	mu_assert_true(rz_crypto_update(cry, serpent_exp, sizeof(serpent_exp)), "serpent decrypt update");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, 16, "serpent decrypt len");
	mu_assert_memeq(out, serpent_key, 16, "serpent-ecb decrypt round-trip");

	// CPS2 (previously hit signed 1 << 31 UB in expand_subkey)
	rz_crypto_reset(cry);
	const ut8 cps2_key[8] = { 0x94, 0x2a, 0x57, 0x02, 0x05, 0xac, 0x14, 0x0e };
	const ut8 cps2_in[16] = {
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x32,
		0x44, 0xd3, 0x1b, 0x9d, 0xeb, 0xa9, 0x0a, 0xc1
	};
	const ut8 cps2_exp[16] = {
		0xd5, 0x64, 0x28, 0x32, 0xbc, 0x24, 0xac, 0x56,
		0x00, 0x00, 0xfe, 0x02, 0x00, 0x00, 0xfe, 0x02
	};
	mu_assert_true(rz_crypto_use(cry, "cps2"), "use cps2");
	mu_assert_true(rz_crypto_set_key(cry, cps2_key, sizeof(cps2_key), 0, RZ_CRYPTO_DIR_ENCRYPT), "cps2 key");
	mu_assert_true(rz_crypto_update(cry, cps2_in, sizeof(cps2_in)), "cps2 update");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, 16, "cps2 output len");
	mu_assert_memeq(out, cps2_exp, 16, "cps2 encrypt matches test vector");

	// RC6 128-bit (previously hit shift-by-32 UB in ROTL/ROTR and signed shift in rc6_decrypt)
	rz_crypto_reset(cry);
	const ut8 rc6_key[16] = {
		0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
		0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78
	};
	const ut8 rc6_in[16] = {
		0x02, 0x13, 0x24, 0x35, 0x46, 0x57, 0x68, 0x79,
		0x8a, 0x9b, 0xac, 0xbd, 0xce, 0xdf, 0xe0, 0xf1
	};
	const ut8 rc6_exp[16] = {
		0x52, 0x4e, 0x19, 0x2f, 0x47, 0x15, 0xc6, 0x23,
		0x1f, 0x51, 0xf6, 0x36, 0x7e, 0xa4, 0x3f, 0x18
	};
	mu_assert_true(rz_crypto_use(cry, "rc6"), "use rc6");
	mu_assert_true(rz_crypto_set_key(cry, rc6_key, sizeof(rc6_key), 0, RZ_CRYPTO_DIR_ENCRYPT), "rc6 key");
	mu_assert_true(rz_crypto_update(cry, rc6_in, sizeof(rc6_in)), "rc6 update");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, 16, "rc6 output len");
	mu_assert_memeq(out, rc6_exp, 16, "rc6 encrypt matches test vector");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "rc6"), "use rc6 decrypt");
	mu_assert_true(rz_crypto_set_key(cry, rc6_key, sizeof(rc6_key), 0, RZ_CRYPTO_DIR_DECRYPT), "rc6 decrypt key");
	mu_assert_true(rz_crypto_update(cry, rc6_exp, sizeof(rc6_exp)), "rc6 decrypt update");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, 16, "rc6 decrypt len");
	mu_assert_memeq(out, rc6_in, 16, "rc6 decrypt round-trip");

	// Blowfish (previously hit signed byte << 24 UB in blowfish_init_state/crypt/decrypt)
	rz_crypto_reset(cry);
	const ut8 bf_key_hibits[4] = { 0x80, 0xfe, 0x01, 0xff };
	const ut8 bf_in[16] = {
		0x80, 0x91, 0xa2, 0xb3, 0xc4, 0xd5, 0xe6, 0xf7,
		0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10
	};
	mu_assert_true(rz_crypto_use(cry, "blowfish"), "use blowfish");
	mu_assert_true(rz_crypto_set_key(cry, bf_key_hibits, sizeof(bf_key_hibits), 0, RZ_CRYPTO_DIR_ENCRYPT), "blowfish high-bit key");
	mu_assert_true(rz_crypto_update(cry, bf_in, sizeof(bf_in)), "blowfish update");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, 16, "blowfish output len");
	ut8 bf_ct[16];
	memcpy(bf_ct, out, 16);

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "blowfish"), "use blowfish decrypt");
	mu_assert_true(rz_crypto_set_key(cry, bf_key_hibits, sizeof(bf_key_hibits), 0, RZ_CRYPTO_DIR_DECRYPT), "blowfish decrypt key");
	mu_assert_true(rz_crypto_update(cry, bf_ct, sizeof(bf_ct)), "blowfish decrypt update");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, 16, "blowfish decrypt len");
	mu_assert_memeq(out, bf_in, 16, "blowfish high-bit key decrypt round-trip");

	rz_crypto_free(cry);
	mu_end;
}

static bool test_chacha20_rfc8439(void) {
	/* RFC 8439 Section 2.4.2 test vector */
	const ut8 key[RZ_CHACHA20_KEY_SIZE] = {
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
	};
	const ut8 iv_ctr1[RZ_CHACHA20_IV_COUNTER_SIZE] = {
		0x01, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00
	};
	const ut8 *nonce = iv_ctr1 + sizeof(ut32);
	const char plaintext[] =
		"Ladies and Gentlemen of the class of '99: "
		"If I could offer you only one tip for the future, sunscreen would be it.";
	const size_t pt_len = sizeof(plaintext) - 1;
	const ut8 expected_ct[] = {
		0x6e, 0x2e, 0x35, 0x9a, 0x25, 0x68, 0xf9, 0x80,
		0x41, 0xba, 0x07, 0x28, 0xdd, 0x0d, 0x69, 0x81,
		0xe9, 0x7e, 0x7a, 0xec, 0x1d, 0x43, 0x60, 0xc2,
		0x0a, 0x27, 0xaf, 0xcc, 0xfd, 0x9f, 0xae, 0x0b,
		0xf9, 0x1b, 0x65, 0xc5, 0x52, 0x47, 0x33, 0xab,
		0x8f, 0x59, 0x3d, 0xab, 0xcd, 0x62, 0xb3, 0x57,
		0x16, 0x39, 0xd6, 0x24, 0xe6, 0x51, 0x52, 0xab,
		0x8f, 0x53, 0x0c, 0x35, 0x9f, 0x08, 0x61, 0xd8,
		0x07, 0xca, 0x0d, 0xbf, 0x50, 0x0d, 0x6a, 0x61,
		0x56, 0xa3, 0x8e, 0x08, 0x8a, 0x22, 0xb6, 0x5e,
		0x52, 0xbc, 0x51, 0x4d, 0x16, 0xcc, 0xf8, 0x06,
		0x81, 0x8c, 0xe9, 0x1a, 0xb7, 0x79, 0x37, 0x36,
		0x5a, 0xf9, 0x0b, 0xbf, 0x74, 0xa3, 0x5b, 0xe6,
		0xb4, 0x0b, 0x8e, 0xed, 0xf2, 0x78, 0x5e, 0x42,
		0x87, 0x4d
	};
	mu_assert_eq(pt_len, sizeof(expected_ct), "RFC 8439 vector length");
	mu_assert_streq(rz_crypto_name(RZ_CRYPTO_CHACHA20), "chacha20", "crypto selector name");

	/* One-shot API encrypt, zero-len no-op, and in-place decrypt */
	ut8 buf[sizeof(expected_ct)] = { 0 };
	mu_assert_true(rz_chacha20_crypt(key, nonce, 1, NULL, NULL, 0), "zero-len crypt");
	mu_assert_true(rz_chacha20_crypt(key, nonce, 1, (const ut8 *)plaintext, buf, pt_len), "one-shot encrypt");
	mu_assert_memeq(buf, expected_ct, sizeof(expected_ct), "one-shot RFC 8439 ciphertext");
	mu_assert_true(rz_chacha20_crypt(key, nonce, 1, buf, buf, pt_len), "in-place decrypt");
	mu_assert_memeq(buf, (const ut8 *)plaintext, pt_len, "in-place decrypted plaintext");

	/* Plugin API: single-shot encrypt + chunked streaming decrypt across block boundaries */
	RzCrypto *cry = rz_crypto_new();
	mu_assert_notnull(cry, "crypto_new");
	mu_assert_true(rz_crypto_use(cry, "chacha20"), "use chacha20");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key");
	mu_assert_eq(cry->h->get_key_size(cry), RZ_CHACHA20_KEY_SIZE, "key size");
	mu_assert_true(rz_crypto_set_iv(cry, iv_ctr1, sizeof(iv_ctr1)), "set 16-byte IV");
	mu_assert_true(rz_crypto_update(cry, (const ut8 *)plaintext, (int)pt_len), "plugin encrypt");
	mu_assert_true(rz_crypto_final(cry, NULL, 0), "plugin empty final");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(expected_ct), "plugin ciphertext len");
	mu_assert_memeq(out, expected_ct, sizeof(expected_ct), "plugin RFC 8439 ciphertext");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "chacha20"), "reuse chacha20");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_DECRYPT), "set decrypt key");
	mu_assert_true(rz_crypto_set_iv(cry, iv_ctr1, sizeof(iv_ctr1)), "set decrypt IV");
	const size_t chunks[] = { 7, 57, 13, 37 };
	size_t off = 0;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(chunks) - 1; i++) {
		mu_assert_true(rz_crypto_update(cry, expected_ct + off, (int)chunks[i]), "chunk update");
		off += chunks[i];
	}
	mu_assert_true(rz_crypto_final(cry, expected_ct + off, (int)chunks[RZ_ARRAY_SIZE(chunks) - 1]), "chunk final");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)pt_len, "streamed plaintext len");
	mu_assert_memeq(out, (const ut8 *)plaintext, pt_len, "streamed RFC 8439 plaintext");

	/* 12-byte nonce (default counter = 0) */
	const char msg0[] = "hello rizin chacha20!";
	const ut8 expected_ctr0[] = {
		0xc7, 0x60, 0x72, 0x2c, 0xd4, 0x80, 0x47, 0x20,
		0xfb, 0x5b, 0xf4, 0xa0, 0x09, 0x7c, 0x6f, 0xcc,
		0xba, 0x39, 0x90, 0x1a, 0x4c
	};
	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "chacha20"), "use chacha20 ctr0");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key ctr0");
	mu_assert_true(rz_crypto_set_iv(cry, nonce, RZ_CHACHA20_NONCE_SIZE), "set 12-byte nonce");
	mu_assert_true(rz_crypto_final(cry, (const ut8 *)msg0, (int)(sizeof(msg0) - 1)), "encrypt ctr0");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(expected_ctr0), "ctr0 len");
	mu_assert_memeq(out, expected_ctr0, sizeof(expected_ctr0), "ctr0 ciphertext");

	rz_crypto_free(cry);
	mu_end;
}

static bool test_chacha20_errors(void) {
	const ut8 key[RZ_CHACHA20_KEY_SIZE] = { 0 };
	const ut8 iv_max_ctr[RZ_CHACHA20_IV_COUNTER_SIZE] = {
		0xff, 0xff, 0xff, 0xff,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00
	};
	const ut8 block[RZ_CHACHA20_BLOCK_SIZE] = { 0 };
	ut8 over_out[RZ_CHACHA20_BLOCK_SIZE + 1] = { 0 };

	RzCrypto *cry = rz_crypto_new();
	mu_assert_notnull(cry, "crypto_new");
	mu_assert_true(rz_crypto_use(cry, "chacha20"), "use chacha20");
	mu_assert_eq(cry->h->get_key_size(cry), 0, "unset key size is 0");
	mu_assert_false(rz_crypto_update(cry, block, sizeof(block)), "update without key fails");
	mu_assert_false(rz_crypto_set_key(cry, key, RZ_CHACHA20_KEY_SIZE / 2, 0, RZ_CRYPTO_DIR_ENCRYPT), "short key rejected");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "valid key");
	mu_assert_false(rz_crypto_update(cry, block, sizeof(block)), "update without IV fails");
	mu_assert_false(rz_crypto_set_iv(cry, iv_max_ctr, RZ_CHACHA20_NONCE_SIZE - 1), "invalid IV length rejected");
	mu_assert_true(rz_crypto_set_iv(cry, iv_max_ctr, sizeof(iv_max_ctr)), "max counter IV accepted");
	mu_assert_true(rz_crypto_update(cry, NULL, 0), "zero-len update succeeds");
	mu_assert_false(rz_crypto_update(cry, block, -1), "negative len fails");
	mu_assert_false(rz_crypto_update(cry, NULL, 1), "NULL buf with positive len fails");
	mu_assert_true(rz_crypto_update(cry, block, sizeof(block)), "last block at UT32_MAX succeeds");
	mu_assert_false(rz_crypto_update(cry, block, 1), "counter wrap past UT32_MAX fails");
	mu_assert_false(rz_chacha20_crypt(key, iv_max_ctr + sizeof(ut32), UT32_MAX, over_out, over_out, sizeof(over_out)), "one-shot counter wrap fails");
	rz_crypto_free(cry);
	mu_end;
}

static bool test_xchacha20_draft(void) {
	/* draft-irtf-cfrg-xchacha Section 2.2.1 (HChaCha20) */
	const ut8 hkey[RZ_CHACHA20_KEY_SIZE] = {
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
	};
	const ut8 hnonce[RZ_HCHACHA20_NONCE_SIZE] = {
		0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a,
		0x00, 0x00, 0x00, 0x00, 0x31, 0x41, 0x59, 0x27
	};
	const ut8 expected_subkey[RZ_CHACHA20_KEY_SIZE] = {
		0x82, 0x41, 0x3b, 0x42, 0x27, 0xb2, 0x7b, 0xfe,
		0xd3, 0x0e, 0x42, 0x50, 0x8a, 0x87, 0x7d, 0x73,
		0xa0, 0xf9, 0xe4, 0xd5, 0x8a, 0x74, 0xa8, 0x53,
		0xc1, 0x2e, 0xc4, 0x13, 0x26, 0xd3, 0xec, 0xdc
	};
	ut8 subkey[RZ_CHACHA20_KEY_SIZE] = { 0 };
	rz_hchacha20(hkey, hnonce, subkey);
	mu_assert_memeq(subkey, expected_subkey, sizeof(expected_subkey), "HChaCha20 Section 2.2.1");

	/* draft-irtf-cfrg-xchacha Section 2.3.1 (XChaCha20) */
	const ut8 xkey[RZ_CHACHA20_KEY_SIZE] = {
		0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
		0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
		0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
		0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f
	};
	const ut8 iv_ctr1[RZ_XCHACHA20_IV_COUNTER_SIZE] = {
		0x01, 0x00, 0x00, 0x00,
		0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
		0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
		0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57
	};
	const ut8 *xnonce = iv_ctr1 + sizeof(ut32);
	const char plaintext[] =
		"Ladies and Gentlemen of the class of '99: "
		"If I could offer you only one tip for the future, sunscreen would be it.";
	const size_t pt_len = sizeof(plaintext) - 1;
	const ut8 expected_ct[] = {
		0xbd, 0x6d, 0x17, 0x9d, 0x3e, 0x83, 0xd4, 0x3b,
		0x95, 0x76, 0x57, 0x94, 0x93, 0xc0, 0xe9, 0x39,
		0x57, 0x2a, 0x17, 0x00, 0x25, 0x2b, 0xfa, 0xcc,
		0xbe, 0xd2, 0x90, 0x2c, 0x21, 0x39, 0x6c, 0xbb,
		0x73, 0x1c, 0x7f, 0x1b, 0x0b, 0x4a, 0xa6, 0x44,
		0x0b, 0xf3, 0xa8, 0x2f, 0x4e, 0xda, 0x7e, 0x39,
		0xae, 0x64, 0xc6, 0x70, 0x8c, 0x54, 0xc2, 0x16,
		0xcb, 0x96, 0xb7, 0x2e, 0x12, 0x13, 0xb4, 0x52,
		0x2f, 0x8c, 0x9b, 0xa4, 0x0d, 0xb5, 0xd9, 0x45,
		0xb1, 0x1b, 0x69, 0xb9, 0x82, 0xc1, 0xbb, 0x9e,
		0x3f, 0x3f, 0xac, 0x2b, 0xc3, 0x69, 0x48, 0x8f,
		0x76, 0xb2, 0x38, 0x35, 0x65, 0xd3, 0xff, 0xf9,
		0x21, 0xf9, 0x66, 0x4c, 0x97, 0x63, 0x7d, 0xa9,
		0x76, 0x88, 0x12, 0xf6, 0x15, 0xc6, 0x8b, 0x13,
		0xb5, 0x2e
	};
	mu_assert_eq(pt_len, sizeof(expected_ct), "XChaCha20 vector length");
	mu_assert_streq(rz_crypto_name(RZ_CRYPTO_XCHACHA20), "xchacha20", "xchacha20 selector name");

	ut8 buf[sizeof(expected_ct)] = { 0 };
	mu_assert_true(rz_xchacha20_crypt(xkey, xnonce, 1, NULL, NULL, 0), "zero-len xchacha20");
	mu_assert_true(rz_xchacha20_crypt(xkey, xnonce, 1, (const ut8 *)plaintext, buf, pt_len), "one-shot xchacha20 encrypt");
	mu_assert_memeq(buf, expected_ct, sizeof(expected_ct), "one-shot XChaCha20 ciphertext");
	mu_assert_true(rz_xchacha20_crypt(xkey, xnonce, 1, buf, buf, pt_len), "in-place xchacha20 decrypt");
	mu_assert_memeq(buf, (const ut8 *)plaintext, pt_len, "in-place XChaCha20 plaintext");

	/* Plugin API: set_iv BEFORE set_key, single-shot encrypt + chunked streaming decrypt */
	RzCrypto *cry = rz_crypto_new();
	mu_assert_notnull(cry, "crypto_new");
	mu_assert_true(rz_crypto_use(cry, "xchacha20"), "use xchacha20");
	mu_assert_true(rz_crypto_set_iv(cry, iv_ctr1, sizeof(iv_ctr1)), "set 28-byte IV first");
	mu_assert_true(rz_crypto_set_key(cry, xkey, sizeof(xkey), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key after IV");
	mu_assert_eq(cry->h->get_key_size(cry), RZ_CHACHA20_KEY_SIZE, "xchacha20 key size");
	mu_assert_true(rz_crypto_update(cry, (const ut8 *)plaintext, (int)pt_len), "plugin xchacha20 encrypt");
	mu_assert_true(rz_crypto_final(cry, NULL, 0), "plugin xchacha20 empty final");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(expected_ct), "plugin xchacha20 ct len");
	mu_assert_memeq(out, expected_ct, sizeof(expected_ct), "plugin XChaCha20 ciphertext");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xchacha20"), "reuse xchacha20");
	mu_assert_true(rz_crypto_set_key(cry, xkey, sizeof(xkey), 0, RZ_CRYPTO_DIR_DECRYPT), "set decrypt key");
	mu_assert_true(rz_crypto_set_iv(cry, iv_ctr1, sizeof(iv_ctr1)), "set decrypt IV");
	const size_t chunks[] = { 11, 53, 19, 31 };
	size_t off = 0;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(chunks) - 1; i++) {
		mu_assert_true(rz_crypto_update(cry, expected_ct + off, (int)chunks[i]), "xchacha20 chunk update");
		off += chunks[i];
	}
	mu_assert_true(rz_crypto_final(cry, expected_ct + off, (int)chunks[RZ_ARRAY_SIZE(chunks) - 1]), "xchacha20 chunk final");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)pt_len, "streamed xchacha20 pt len");
	mu_assert_memeq(out, (const ut8 *)plaintext, pt_len, "streamed XChaCha20 plaintext");

	/* 24-byte nonce (default counter = 0) */
	const char msg0[] = "hello rizin xchacha20!";
	const ut8 expected_ctr0[] = {
		0xed, 0x8b, 0x5d, 0x7a, 0x5c, 0x5d, 0x51, 0xaf,
		0x58, 0x7c, 0x5a, 0x7c, 0x2a, 0x45, 0x25, 0x1e,
		0x5f, 0x06, 0xeb, 0xa1, 0x69, 0x11
	};
	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xchacha20"), "use xchacha20 ctr0");
	mu_assert_true(rz_crypto_set_key(cry, hkey, sizeof(hkey), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key ctr0");
	mu_assert_true(rz_crypto_set_iv(cry, xnonce, RZ_XCHACHA20_NONCE_SIZE), "set 24-byte nonce");
	mu_assert_true(rz_crypto_final(cry, (const ut8 *)msg0, (int)(sizeof(msg0) - 1)), "encrypt ctr0");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(expected_ctr0), "xchacha20 ctr0 len");
	mu_assert_memeq(out, expected_ctr0, sizeof(expected_ctr0), "xchacha20 ctr0 ct");

	rz_crypto_free(cry);
	mu_end;
}

static bool test_xchacha20_errors(void) {
	const ut8 key[RZ_CHACHA20_KEY_SIZE] = { 0 };
	const ut8 iv_max_ctr[RZ_XCHACHA20_IV_COUNTER_SIZE] = {
		0xff, 0xff, 0xff, 0xff,
		0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
		0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
		0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57
	};
	const ut8 block[RZ_CHACHA20_BLOCK_SIZE] = { 0 };
	ut8 over_out[RZ_CHACHA20_BLOCK_SIZE + 1] = { 0 };

	RzCrypto *cry = rz_crypto_new();
	mu_assert_notnull(cry, "crypto_new");
	mu_assert_true(rz_crypto_use(cry, "xchacha20"), "use xchacha20");
	mu_assert_eq(cry->h->get_key_size(cry), 0, "unset key size is 0");
	mu_assert_false(rz_crypto_update(cry, block, sizeof(block)), "update without key fails");
	mu_assert_false(rz_crypto_set_key(cry, key, RZ_CHACHA20_KEY_SIZE / 2, 0, RZ_CRYPTO_DIR_ENCRYPT), "short key rejected");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "valid key");
	mu_assert_false(rz_crypto_update(cry, block, sizeof(block)), "update without IV fails");
	mu_assert_false(rz_crypto_set_iv(cry, iv_max_ctr, RZ_CHACHA20_NONCE_SIZE), "12-byte IV rejected for xchacha20");
	mu_assert_true(rz_crypto_set_iv(cry, iv_max_ctr, sizeof(iv_max_ctr)), "28-byte max counter IV accepted");
	mu_assert_true(rz_crypto_update(cry, NULL, 0), "zero-len update succeeds");
	mu_assert_false(rz_crypto_update(cry, block, -1), "negative len fails");
	mu_assert_false(rz_crypto_update(cry, NULL, 1), "NULL buf with positive len fails");
	mu_assert_true(rz_crypto_update(cry, block, sizeof(block)), "last block at UT32_MAX succeeds");
	mu_assert_false(rz_crypto_update(cry, block, 1), "counter wrap past UT32_MAX fails");
	mu_assert_false(rz_xchacha20_crypt(key, iv_max_ctr + sizeof(ut32), UT32_MAX, over_out, over_out, sizeof(over_out)), "one-shot counter wrap fails");

	/* Multi-block counter boundary at UT32_MAX - 1: atomic rejection, exact drain, and aligned exhaustion */
	ut8 iv_near_max[RZ_XCHACHA20_IV_COUNTER_SIZE];
	memcpy(iv_near_max, iv_max_ctr, sizeof(iv_near_max));
	iv_near_max[0] = 0xfe;
	ut8 msg2[RZ_CHACHA20_BLOCK_SIZE * 2];
	ut8 ref2[RZ_CHACHA20_BLOCK_SIZE * 2];
	for (size_t i = 0; i < sizeof(msg2); i++) {
		msg2[i] = (ut8)(i * 7U + 3U);
	}
	mu_assert_true(rz_xchacha20_crypt(key, iv_near_max + sizeof(ut32), UT32_MAX - 1, msg2, ref2, sizeof(msg2)), "one-shot near-max 2 blocks");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xchacha20"), "use xchacha20 near-max partial");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key near-max");
	mu_assert_true(rz_crypto_set_iv(cry, iv_near_max, sizeof(iv_near_max)), "set near-max IV");
	ut8 over2[RZ_CHACHA20_BLOCK_SIZE * 2 + 1] = { 0 };
	mu_assert_false(rz_crypto_update(cry, over2, sizeof(over2)), "3 blocks at UT32_MAX-1 rejected");
	mu_assert_true(rz_crypto_update(cry, msg2, 100), "100 bytes across UT32_MAX-1 and UT32_MAX");
	mu_assert_false(rz_crypto_update(cry, msg2 + 100, 29), "exceeding remaining buffered bytes fails");
	mu_assert_true(rz_crypto_update(cry, msg2 + 100, 28), "exact drain of remaining buffered bytes succeeds");
	mu_assert_false(rz_crypto_update(cry, block, 1), "byte after exact drain fails");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(ref2), "near-max partial total len");
	mu_assert_memeq(out, ref2, sizeof(ref2), "near-max partial matches one-shot");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xchacha20"), "use xchacha20 near-max aligned");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key near-max aligned");
	mu_assert_true(rz_crypto_set_iv(cry, iv_near_max, sizeof(iv_near_max)), "set near-max IV aligned");
	mu_assert_true(rz_crypto_update(cry, msg2, sizeof(msg2)), "exact 2 full blocks at UT32_MAX-1");
	mu_assert_false(rz_crypto_update(cry, block, 1), "byte after aligned UT32_MAX exhaustion fails");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(ref2), "near-max aligned total len");
	mu_assert_memeq(out, ref2, sizeof(ref2), "near-max aligned matches one-shot");

	rz_crypto_free(cry);
	mu_end;
}

static bool test_xchacha20_streaming_boundaries(void) {
	const ut8 key[RZ_CHACHA20_KEY_SIZE] = {
		0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
		0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
		0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
		0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f
	};
	const ut8 iv_ctr5[RZ_XCHACHA20_IV_COUNTER_SIZE] = {
		0x05, 0x00, 0x00, 0x00,
		0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
		0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
		0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57
	};
	const ut8 *nonce = iv_ctr5 + sizeof(ut32);

	/* 658 bytes (> 10 blocks) covering every partial-drain, full-block, and tail transition */
	const size_t chunks[] = { 1, 7, 56, 128, 130, 63, 191, 65, 17 };
	ut8 pt[658];
	ut8 expected[658];
	for (size_t i = 0; i < sizeof(pt); i++) {
		pt[i] = (ut8)((i * 31U + 17U) & 0xffU);
	}
	mu_assert_true(rz_xchacha20_crypt(key, nonce, 5, pt, expected, sizeof(pt)), "one-shot 658B");

	RzCrypto *cry = rz_crypto_new();
	mu_assert_notnull(cry, "crypto_new");
	mu_assert_true(rz_crypto_use(cry, "xchacha20"), "use xchacha20 single-shot");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key");
	mu_assert_true(rz_crypto_set_iv(cry, iv_ctr5, sizeof(iv_ctr5)), "set IV");
	mu_assert_true(rz_crypto_update(cry, pt, (int)sizeof(pt)), "plugin single-shot 658B");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(expected), "single-shot len");
	mu_assert_memeq(out, expected, sizeof(expected), "single-shot matches one-shot");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xchacha20"), "use xchacha20 multi-chunk");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key chunked");
	mu_assert_true(rz_crypto_set_iv(cry, iv_ctr5, sizeof(iv_ctr5)), "set IV chunked");
	size_t off = 0;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(chunks); i++) {
		mu_assert_true(rz_crypto_update(cry, pt + off, (int)chunks[i]), "chunked update");
		off += chunks[i];
	}
	mu_assert_eq(off, sizeof(pt), "chunk sum matches payload");
	mu_assert_true(rz_crypto_final(cry, NULL, 0), "chunked final");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(expected), "chunked len");
	mu_assert_memeq(out, expected, sizeof(expected), "chunked matches one-shot");

	/* Multi-KiB contiguous chunk (1 + 4096 + 64 = 4161 bytes) */
	ut8 large_pt[4161];
	ut8 large_expected[4161];
	for (size_t i = 0; i < sizeof(large_pt); i++) {
		large_pt[i] = (ut8)((i * 13U + 5U) & 0xffU);
	}
	mu_assert_true(rz_xchacha20_crypt(key, nonce, 0, large_pt, large_expected, sizeof(large_pt)), "one-shot 4161B");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xchacha20"), "use xchacha20 4KiB");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key 4KiB");
	mu_assert_true(rz_crypto_set_iv(cry, nonce, RZ_XCHACHA20_NONCE_SIZE), "set 24B nonce 4KiB");
	mu_assert_true(rz_crypto_update(cry, large_pt, 1), "4KiB chunk 1B");
	mu_assert_true(rz_crypto_update(cry, large_pt + 1, 4096), "4KiB chunk 4096B");
	mu_assert_true(rz_crypto_final(cry, large_pt + 4097, 64), "4KiB chunk 64B");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(large_expected), "4KiB len");
	mu_assert_memeq(out, large_expected, sizeof(large_expected), "4KiB chunked matches one-shot");

	rz_crypto_free(cry);
	mu_end;
}

static bool test_salsa20_vectors(void) {
	/* eSTREAM Set 1 Vector 0 (256-bit and 128-bit) */
	ut8 k_estream[RZ_SALSA20_KEY256_SIZE] = { 0 };
	k_estream[0] = 0x80;
	const ut8 n_zero[RZ_SALSA20_NONCE_SIZE] = { 0 };
	const ut8 zeros[16] = { 0 };
	const ut8 estream_256[16] = {
		0xe3, 0xbe, 0x8f, 0xdd, 0x8b, 0xec, 0xa2, 0xe3,
		0xea, 0x8e, 0xf9, 0x47, 0x5b, 0x29, 0xa6, 0xe7
	};
	const ut8 estream_128[16] = {
		0x4d, 0xfa, 0x5e, 0x48, 0x1d, 0xa2, 0x3e, 0xa0,
		0x9a, 0x31, 0x02, 0x20, 0x50, 0x85, 0x99, 0x36
	};
	ut8 out_ks[16] = { 0 };
	mu_assert_true(rz_salsa20_crypt(k_estream, RZ_SALSA20_KEY256_SIZE, n_zero, 0, zeros, out_ks, sizeof(zeros)), "eSTREAM 256");
	mu_assert_memeq(out_ks, estream_256, sizeof(estream_256), "eSTREAM Salsa20-256 vector");
	mu_assert_true(rz_salsa20_crypt(k_estream, RZ_SALSA20_KEY128_SIZE, n_zero, 0, zeros, out_ks, sizeof(zeros)), "eSTREAM 128");
	mu_assert_memeq(out_ks, estream_128, sizeof(estream_128), "eSTREAM Salsa20-128 vector");
	mu_assert_true(rz_salsa20_crypt(k_estream, RZ_SALSA20_KEY256_SIZE, n_zero, 0, NULL, NULL, 0), "zero-len salsa20");
	mu_assert_false(rz_salsa20_crypt(k_estream, RZ_SALSA20_KEY128_SIZE - 1, n_zero, 0, zeros, out_ks, sizeof(zeros)), "bad keylen");
	mu_assert_streq(rz_crypto_name(RZ_CRYPTO_SALSA20), "salsa20", "salsa20 selector");

	/* Multi-block streaming & counter IV (74 bytes > 64-byte block) */
	const ut8 key[RZ_SALSA20_KEY256_SIZE] = {
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
	};
	const ut8 iv_ctr1[RZ_SALSA20_IV_COUNTER_SIZE] = {
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
	};
	const char pt[] = "Salsa20 stream cipher verification across 64-byte block boundary in rizin!";
	const size_t pt_len = sizeof(pt) - 1;
	const ut8 expected_256[] = {
		0x7e, 0xe7, 0x4a, 0xd5, 0xef, 0x16, 0x2c, 0xb2, 0x07, 0xe9, 0xb5, 0x8a,
		0xc6, 0x26, 0x4e, 0x87, 0xd1, 0x1f, 0x5f, 0x3b, 0xd7, 0xde, 0x83, 0x19,
		0x7f, 0x15, 0x3b, 0x2a, 0x7f, 0x76, 0xa8, 0x55, 0xb3, 0xe9, 0x48, 0x2d,
		0x91, 0x6f, 0x8f, 0x40, 0x1f, 0x64, 0x3c, 0x7c, 0x7b, 0xfb, 0x7f, 0x25,
		0x69, 0x15, 0x46, 0x85, 0xce, 0x73, 0x1c, 0xee, 0x17, 0xad, 0x46, 0x4f,
		0xaa, 0x2b, 0x8e, 0xa5, 0x29, 0xc3, 0xda, 0xe3, 0xa2, 0x58, 0x3c, 0x13,
		0xdc, 0x67
	};
	const ut8 expected_128[] = {
		0x75, 0xbf, 0x40, 0xa7, 0xbf, 0xa6, 0xee, 0xd2, 0x35, 0xf6, 0x37, 0xdb,
		0x69, 0xa2, 0x83, 0xd0, 0xc5, 0x22, 0xbb, 0x99, 0x06, 0x92, 0x37, 0x6f,
		0x37, 0xd5, 0x61, 0x22, 0xd1, 0x9b, 0x6e, 0x3d, 0x85, 0x59, 0xc2, 0xc8,
		0xf0, 0x6a, 0x57, 0x32, 0x33, 0xb9, 0x13, 0x13, 0xa7, 0x5d, 0x08, 0x4c,
		0x9c, 0x08, 0xc9, 0x6a, 0xb9, 0x4a, 0x5b, 0xe0, 0x25, 0x2a, 0xef, 0xef,
		0xf9, 0xa1, 0xf8, 0xc3, 0x9b, 0x4d, 0x8e, 0xa8, 0xce, 0x5d, 0x25, 0xfa,
		0x80, 0x02
	};
	const ut8 expected_ctr1[] = {
		0x5a, 0xcb, 0xd8, 0xb0, 0xb1, 0x03, 0x76, 0x5a, 0xc1, 0x32, 0xd7, 0x16,
		0x4a, 0xa3, 0x7b, 0x4f, 0x21, 0x12, 0x2b, 0x22, 0x2a, 0x39, 0x10, 0x0e,
		0x8b, 0xcf, 0xfe, 0x90, 0x6e, 0x5d, 0xc2, 0x22, 0x24, 0x26, 0x0e, 0x3f,
		0x8e, 0x3f, 0x6c, 0x50, 0x94, 0xf6, 0x62, 0xb9, 0x19, 0x27, 0x94, 0xee,
		0x28, 0x92, 0x50, 0x03, 0x7b, 0xbe, 0xa0, 0x8c, 0x8c, 0xff, 0xbf, 0x85,
		0x5e, 0xeb, 0x39, 0xaf, 0x40, 0x98, 0x8f, 0x72, 0xf4, 0x13, 0x5f, 0x3a,
		0x2d, 0x01
	};
	mu_assert_eq(pt_len, sizeof(expected_256), "pt len");

	RzCrypto *cry = rz_crypto_new();
	mu_assert_notnull(cry, "crypto_new");
	mu_assert_true(rz_crypto_use(cry, "salsa20"), "use salsa20");
	mu_assert_true(rz_crypto_set_key(cry, key, RZ_SALSA20_KEY256_SIZE, 0, RZ_CRYPTO_DIR_ENCRYPT), "set 256 key");
	mu_assert_eq(cry->h->get_key_size(cry), RZ_SALSA20_KEY256_SIZE, "256 key size");
	mu_assert_true(rz_crypto_set_iv(cry, iv_ctr1, RZ_SALSA20_NONCE_SIZE), "set 8B nonce");
	const size_t chunks[] = { 13, 51, 10 };
	size_t off = 0;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(chunks) - 1; i++) {
		mu_assert_true(rz_crypto_update(cry, (const ut8 *)pt + off, (int)chunks[i]), "salsa20 chunk");
		off += chunks[i];
	}
	mu_assert_true(rz_crypto_final(cry, (const ut8 *)pt + off, (int)chunks[RZ_ARRAY_SIZE(chunks) - 1]), "salsa20 final");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)pt_len, "salsa20 256 len");
	mu_assert_memeq(out, expected_256, sizeof(expected_256), "salsa20 256 streamed");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "salsa20"), "use salsa20 128");
	mu_assert_true(rz_crypto_set_key(cry, key, RZ_SALSA20_KEY128_SIZE, 0, RZ_CRYPTO_DIR_ENCRYPT), "set 128 key");
	mu_assert_eq(cry->h->get_key_size(cry), RZ_SALSA20_KEY128_SIZE, "128 key size");
	mu_assert_true(rz_crypto_set_iv(cry, iv_ctr1, RZ_SALSA20_NONCE_SIZE), "set 8B nonce 128");
	mu_assert_true(rz_crypto_update(cry, (const ut8 *)pt, (int)pt_len), "salsa20 128 update");
	mu_assert_true(rz_crypto_final(cry, NULL, 0), "salsa20 empty final");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_memeq(out, expected_128, sizeof(expected_128), "salsa20 128 ct");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "salsa20"), "use salsa20 ctr1");
	mu_assert_true(rz_crypto_set_key(cry, key, RZ_SALSA20_KEY256_SIZE, 0, RZ_CRYPTO_DIR_ENCRYPT), "set key ctr1");
	mu_assert_true(rz_crypto_set_iv(cry, iv_ctr1, sizeof(iv_ctr1)), "set 16B counter IV");
	mu_assert_true(rz_crypto_final(cry, (const ut8 *)pt, (int)pt_len), "salsa20 ctr1");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_memeq(out, expected_ctr1, sizeof(expected_ctr1), "salsa20 ctr1 ct");

	rz_crypto_free(cry);
	mu_end;
}

static bool test_xsalsa20_vectors(void) {
	/* NaCl HSalsa20 / XSalsa20 test vector */
	const ut8 key[RZ_SALSA20_KEY256_SIZE] = {
		0x1b, 0x27, 0x55, 0x64, 0x73, 0xe9, 0x85, 0xd4,
		0x62, 0xcd, 0x51, 0x19, 0x7a, 0x9a, 0x46, 0xc7,
		0x60, 0x09, 0x54, 0x9e, 0xac, 0x64, 0x74, 0xf2,
		0x06, 0xc4, 0xee, 0x08, 0x44, 0xf6, 0x83, 0x89
	};
	const ut8 iv_ctr1[RZ_XSALSA20_IV_COUNTER_SIZE] = {
		0x69, 0x69, 0x6e, 0xe9, 0x55, 0xb6, 0x2b, 0x73,
		0xcd, 0x62, 0xbd, 0xa8, 0x75, 0xfc, 0x73, 0xd6,
		0x82, 0x19, 0xe0, 0x03, 0x6b, 0x7a, 0x0b, 0x37,
		0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
	};
	const ut8 expected_subkey[RZ_SALSA20_KEY256_SIZE] = {
		0xdc, 0x90, 0x8d, 0xda, 0x0b, 0x93, 0x44, 0xa9,
		0x53, 0x62, 0x9b, 0x73, 0x38, 0x20, 0x77, 0x88,
		0x80, 0xf3, 0xce, 0xb4, 0x21, 0xbb, 0x61, 0xb9,
		0x1c, 0xbd, 0x4c, 0x3e, 0x66, 0x25, 0x6c, 0xe4
	};
	const ut8 expected_ks0[16] = {
		0xee, 0xa6, 0xa7, 0x25, 0x1c, 0x1e, 0x72, 0x91,
		0x6d, 0x11, 0xc2, 0xcb, 0x21, 0x4d, 0x3c, 0x25
	};
	ut8 subkey[RZ_SALSA20_KEY256_SIZE] = { 0 };
	rz_hsalsa20(key, iv_ctr1, subkey);
	mu_assert_memeq(subkey, expected_subkey, sizeof(expected_subkey), "HSalsa20 NaCl subkey");
	ut8 ks0[16] = { 0 };
	mu_assert_true(rz_xsalsa20_crypt(key, iv_ctr1, 0, ks0, ks0, sizeof(ks0)), "XSalsa20 NaCl ks0");
	mu_assert_memeq(ks0, expected_ks0, sizeof(expected_ks0), "XSalsa20 NaCl vector");
	mu_assert_true(rz_xsalsa20_crypt(key, iv_ctr1, 0, NULL, NULL, 0), "zero-len xsalsa20");
	mu_assert_streq(rz_crypto_name(RZ_CRYPTO_XSALSA20), "xsalsa20", "xsalsa20 selector");

	const char pt[] = "Salsa20 stream cipher verification across 64-byte block boundary in rizin!";
	const size_t pt_len = sizeof(pt) - 1;
	const ut8 expected_xct[] = {
		0xbd, 0xc7, 0xcb, 0x56, 0x7d, 0x2c, 0x42, 0xb1, 0x1e, 0x65, 0xb0, 0xae,
		0x40, 0x20, 0x1c, 0x46, 0x4c, 0x49, 0x7a, 0x78, 0xfc, 0x03, 0x38, 0x00,
		0x5f, 0x0c, 0x79, 0xcd, 0xab, 0xae, 0x8c, 0xe9, 0x5f, 0xf0, 0x44, 0x3b,
		0x17, 0x9b, 0x8f, 0xd5, 0x7e, 0xa2, 0x75, 0x98, 0xf4, 0x75, 0x03, 0xc1,
		0x7f, 0x3b, 0x89, 0xe1, 0x35, 0x4c, 0x36, 0x50, 0x6e, 0x66, 0x49, 0x30,
		0x31, 0xe4, 0x25, 0xef, 0x05, 0x5a, 0x15, 0xf3, 0xd9, 0x08, 0xe7, 0x08,
		0x39, 0x41
	};
	const ut8 expected_xctr1[] = {
		0x76, 0x52, 0x17, 0xa0, 0xca, 0x53, 0xad, 0x41, 0x24, 0x14, 0xaa, 0xa0,
		0xd3, 0x49, 0x88, 0x38, 0x74, 0x7e, 0x96, 0x6b, 0xca, 0x87, 0x98, 0x73,
		0x48, 0xd2, 0x65, 0x1f, 0x31, 0xfe, 0xb8, 0x60, 0xd5, 0xdb, 0x26, 0xa7,
		0x7b, 0x93, 0x53, 0x94, 0x04, 0xf8, 0x1a, 0x0e, 0xc4, 0xb3, 0xdf, 0x8d,
		0x17, 0xf4, 0x74, 0x6e, 0xe8, 0xa8, 0x95, 0x40, 0xdd, 0x4e, 0x45, 0x92,
		0x6e, 0x0e, 0x84, 0x7d, 0xbd, 0x63, 0x32, 0xaa, 0xf0, 0x9d, 0x53, 0x4a,
		0x71, 0x21
	};

	RzCrypto *cry = rz_crypto_new();
	mu_assert_notnull(cry, "crypto_new");
	mu_assert_true(rz_crypto_use(cry, "xsalsa20"), "use xsalsa20");
	mu_assert_true(rz_crypto_set_iv(cry, iv_ctr1, RZ_XSALSA20_NONCE_SIZE), "set 24B IV first");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key after IV");
	mu_assert_eq(cry->h->get_key_size(cry), RZ_SALSA20_KEY256_SIZE, "xsalsa20 key size");
	mu_assert_true(rz_crypto_update(cry, (const ut8 *)pt, 17), "xsalsa20 chunk1");
	mu_assert_true(rz_crypto_update(cry, (const ut8 *)pt + 17, (int)(pt_len - 17)), "xsalsa20 chunk2");
	mu_assert_true(rz_crypto_final(cry, NULL, 0), "xsalsa20 empty final");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)pt_len, "xsalsa20 len");
	mu_assert_memeq(out, expected_xct, sizeof(expected_xct), "xsalsa20 ct");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xsalsa20"), "use xsalsa20 ctr1");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_DECRYPT), "set decrypt key");
	mu_assert_true(rz_crypto_set_iv(cry, iv_ctr1, sizeof(iv_ctr1)), "set 32B counter IV");
	mu_assert_true(rz_crypto_final(cry, expected_xctr1, (int)sizeof(expected_xctr1)), "xsalsa20 ctr1 decrypt");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_memeq(out, (const ut8 *)pt, pt_len, "xsalsa20 ctr1 plaintext");

	rz_crypto_free(cry);
	mu_end;
}

static bool test_salsa20_errors(void) {
	const ut8 key[RZ_SALSA20_KEY256_SIZE] = { 0 };
	const ut8 iv_max[RZ_SALSA20_IV_COUNTER_SIZE] = {
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
	};
	const ut8 xiv_max[RZ_XSALSA20_IV_COUNTER_SIZE] = {
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
		0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
	};
	const ut8 block[RZ_SALSA20_BLOCK_SIZE] = { 0 };
	ut8 over[RZ_SALSA20_BLOCK_SIZE + 1] = { 0 };

	RzCrypto *cry = rz_crypto_new();
	mu_assert_notnull(cry, "crypto_new");
	mu_assert_true(rz_crypto_use(cry, "salsa20"), "use salsa20");
	mu_assert_eq(cry->h->get_key_size(cry), 0, "unset salsa20 key size");
	mu_assert_false(rz_crypto_update(cry, block, sizeof(block)), "salsa20 update no key");
	mu_assert_false(rz_crypto_set_key(cry, key, 10, 0, RZ_CRYPTO_DIR_ENCRYPT), "bad salsa20 key len");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "valid salsa20 key");
	mu_assert_false(rz_crypto_update(cry, block, sizeof(block)), "salsa20 update no iv");
	mu_assert_false(rz_crypto_set_iv(cry, iv_max, 4), "bad salsa20 iv len");
	mu_assert_true(rz_crypto_set_iv(cry, iv_max, sizeof(iv_max)), "max counter iv");
	mu_assert_true(rz_crypto_update(cry, NULL, 0), "zero len update");
	mu_assert_false(rz_crypto_update(cry, block, -1), "neg len");
	mu_assert_false(rz_crypto_update(cry, NULL, 1), "null buf");
	mu_assert_true(rz_crypto_update(cry, block, sizeof(block)), "last block at UT64_MAX");
	mu_assert_false(rz_crypto_update(cry, block, 1), "counter wrap fails");
	mu_assert_false(rz_salsa20_crypt(key, sizeof(key), iv_max, UT64_MAX, over, over, sizeof(over)), "one-shot wrap fails");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xsalsa20"), "use xsalsa20");
	mu_assert_eq(cry->h->get_key_size(cry), 0, "unset xsalsa20 key size");
	mu_assert_false(rz_crypto_update(cry, block, sizeof(block)), "xsalsa20 update no key");
	mu_assert_false(rz_crypto_set_key(cry, key, RZ_SALSA20_KEY128_SIZE, 0, RZ_CRYPTO_DIR_ENCRYPT), "16B key rejected");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "32B key");
	mu_assert_false(rz_crypto_update(cry, block, sizeof(block)), "xsalsa20 update no iv");
	mu_assert_false(rz_crypto_set_iv(cry, xiv_max, RZ_SALSA20_NONCE_SIZE), "8B iv rejected");
	mu_assert_true(rz_crypto_set_iv(cry, xiv_max, sizeof(xiv_max)), "32B max iv");
	mu_assert_true(rz_crypto_update(cry, NULL, 0), "xsalsa20 zero len");
	mu_assert_false(rz_crypto_update(cry, block, -1), "xsalsa20 neg len");
	mu_assert_false(rz_crypto_update(cry, NULL, 1), "xsalsa20 null buf");
	mu_assert_true(rz_crypto_update(cry, block, sizeof(block)), "xsalsa20 last block");
	mu_assert_false(rz_crypto_update(cry, block, 1), "xsalsa20 counter wrap");
	mu_assert_false(rz_xsalsa20_crypt(key, xiv_max, UT64_MAX, over, over, sizeof(over)), "xsalsa20 one-shot wrap");

	/* Multi-block counter boundary at UT64_MAX - 1: atomic rejection, exact drain, and aligned exhaustion */
	ut8 xiv_near_max[RZ_XSALSA20_IV_COUNTER_SIZE];
	memcpy(xiv_near_max, xiv_max, sizeof(xiv_near_max));
	xiv_near_max[RZ_XSALSA20_NONCE_SIZE] = 0xfe;
	ut8 msg2[RZ_SALSA20_BLOCK_SIZE * 2];
	ut8 ref2[RZ_SALSA20_BLOCK_SIZE * 2];
	for (size_t i = 0; i < sizeof(msg2); i++) {
		msg2[i] = (ut8)(i * 11U + 5U);
	}
	mu_assert_true(rz_xsalsa20_crypt(key, xiv_near_max, UT64_MAX - 1, msg2, ref2, sizeof(msg2)), "one-shot near-max 2 blocks");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xsalsa20"), "use xsalsa20 near-max partial");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key near-max");
	mu_assert_true(rz_crypto_set_iv(cry, xiv_near_max, sizeof(xiv_near_max)), "set near-max IV");
	ut8 over2[RZ_SALSA20_BLOCK_SIZE * 2 + 1] = { 0 };
	mu_assert_false(rz_crypto_update(cry, over2, sizeof(over2)), "3 blocks at UT64_MAX-1 rejected");
	mu_assert_true(rz_crypto_update(cry, msg2, 100), "100 bytes across UT64_MAX-1 and UT64_MAX");
	mu_assert_false(rz_crypto_update(cry, msg2 + 100, 29), "exceeding remaining buffered bytes fails");
	mu_assert_true(rz_crypto_update(cry, msg2 + 100, 28), "exact drain of remaining buffered bytes succeeds");
	mu_assert_false(rz_crypto_update(cry, block, 1), "byte after exact drain fails");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(ref2), "near-max partial total len");
	mu_assert_memeq(out, ref2, sizeof(ref2), "near-max partial matches one-shot");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xsalsa20"), "use xsalsa20 near-max aligned");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key near-max aligned");
	mu_assert_true(rz_crypto_set_iv(cry, xiv_near_max, sizeof(xiv_near_max)), "set near-max IV aligned");
	mu_assert_true(rz_crypto_update(cry, msg2, sizeof(msg2)), "exact 2 full blocks at UT64_MAX-1");
	mu_assert_false(rz_crypto_update(cry, block, 1), "byte after aligned UT64_MAX exhaustion fails");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(ref2), "near-max aligned total len");
	mu_assert_memeq(out, ref2, sizeof(ref2), "near-max aligned matches one-shot");

	rz_crypto_free(cry);
	mu_end;
}

static bool test_xsalsa20_streaming_boundaries(void) {
	const ut8 key[RZ_SALSA20_KEY256_SIZE] = {
		0x1b, 0x27, 0x55, 0x64, 0x73, 0xe9, 0x85, 0xd4,
		0x62, 0xcd, 0x51, 0x19, 0x7a, 0x9a, 0x46, 0xc7,
		0x60, 0x09, 0x54, 0x9e, 0xac, 0x64, 0x74, 0xf2,
		0x06, 0xc4, 0xee, 0x08, 0x44, 0xf6, 0x83, 0x89
	};
	const ut8 iv_ctr5[RZ_XSALSA20_IV_COUNTER_SIZE] = {
		0x69, 0x69, 0x6e, 0xe9, 0x55, 0xb6, 0x2b, 0x73,
		0xcd, 0x62, 0xbd, 0xa8, 0x75, 0xfc, 0x73, 0xd6,
		0x82, 0x19, 0xe0, 0x03, 0x6b, 0x7a, 0x0b, 0x37,
		0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
	};

	/* 658 bytes (> 10 blocks) covering every partial-drain, full-block, and tail transition */
	const size_t chunks[] = { 1, 7, 56, 128, 130, 63, 191, 65, 17 };
	ut8 pt[658];
	ut8 expected[658];
	for (size_t i = 0; i < sizeof(pt); i++) {
		pt[i] = (ut8)((i * 29U + 13U) & 0xffU);
	}
	mu_assert_true(rz_xsalsa20_crypt(key, iv_ctr5, 5, pt, expected, sizeof(pt)), "one-shot 658B");

	RzCrypto *cry = rz_crypto_new();
	mu_assert_notnull(cry, "crypto_new");
	mu_assert_true(rz_crypto_use(cry, "xsalsa20"), "use xsalsa20 single-shot");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key");
	mu_assert_true(rz_crypto_set_iv(cry, iv_ctr5, sizeof(iv_ctr5)), "set IV");
	mu_assert_true(rz_crypto_update(cry, pt, (int)sizeof(pt)), "plugin single-shot 658B");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(expected), "single-shot len");
	mu_assert_memeq(out, expected, sizeof(expected), "single-shot matches one-shot");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xsalsa20"), "use xsalsa20 multi-chunk");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key chunked");
	mu_assert_true(rz_crypto_set_iv(cry, iv_ctr5, sizeof(iv_ctr5)), "set IV chunked");
	size_t off = 0;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(chunks); i++) {
		mu_assert_true(rz_crypto_update(cry, pt + off, (int)chunks[i]), "chunked update");
		off += chunks[i];
	}
	mu_assert_eq(off, sizeof(pt), "chunk sum matches payload");
	mu_assert_true(rz_crypto_final(cry, NULL, 0), "chunked final");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(expected), "chunked len");
	mu_assert_memeq(out, expected, sizeof(expected), "chunked matches one-shot");

	/* 64-bit counter low-to-high 32-bit carry boundary (0xffffffff -> 0x100000000+) */
	ut8 iv_carry[RZ_XSALSA20_IV_COUNTER_SIZE];
	memcpy(iv_carry, iv_ctr5, RZ_XSALSA20_NONCE_SIZE);
	iv_carry[RZ_XSALSA20_NONCE_SIZE + 0] = 0xff;
	iv_carry[RZ_XSALSA20_NONCE_SIZE + 1] = 0xff;
	iv_carry[RZ_XSALSA20_NONCE_SIZE + 2] = 0xff;
	iv_carry[RZ_XSALSA20_NONCE_SIZE + 3] = 0xff;
	iv_carry[RZ_XSALSA20_NONCE_SIZE + 4] = 0x00;
	iv_carry[RZ_XSALSA20_NONCE_SIZE + 5] = 0x00;
	iv_carry[RZ_XSALSA20_NONCE_SIZE + 6] = 0x00;
	iv_carry[RZ_XSALSA20_NONCE_SIZE + 7] = 0x00;
	ut8 carry_expected[300];
	mu_assert_true(rz_xsalsa20_crypt(key, iv_carry, 0xffffffffULL, pt, carry_expected, sizeof(carry_expected)), "one-shot carry");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xsalsa20"), "use xsalsa20 carry");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key carry");
	mu_assert_true(rz_crypto_set_iv(cry, iv_carry, sizeof(iv_carry)), "set carry IV");
	const size_t carry_chunks[] = { 17, 128, 63, 92 };
	off = 0;
	for (size_t i = 0; i < RZ_ARRAY_SIZE(carry_chunks); i++) {
		mu_assert_true(rz_crypto_update(cry, pt + off, (int)carry_chunks[i]), "carry chunk");
		off += carry_chunks[i];
	}
	mu_assert_eq(off, sizeof(carry_expected), "carry sum");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(carry_expected), "carry len");
	mu_assert_memeq(out, carry_expected, sizeof(carry_expected), "64-bit carry chunked matches one-shot");

	/* Multi-KiB contiguous chunk (1 + 4096 + 64 = 4161 bytes) */
	ut8 large_pt[4161];
	ut8 large_expected[4161];
	for (size_t i = 0; i < sizeof(large_pt); i++) {
		large_pt[i] = (ut8)((i * 19U + 7U) & 0xffU);
	}
	mu_assert_true(rz_xsalsa20_crypt(key, iv_ctr5, 0, large_pt, large_expected, sizeof(large_pt)), "one-shot 4161B");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xsalsa20"), "use xsalsa20 4KiB");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key 4KiB");
	mu_assert_true(rz_crypto_set_iv(cry, iv_ctr5, RZ_XSALSA20_NONCE_SIZE), "set 24B nonce 4KiB");
	mu_assert_true(rz_crypto_update(cry, large_pt, 1), "4KiB chunk 1B");
	mu_assert_true(rz_crypto_update(cry, large_pt + 1, 4096), "4KiB chunk 4096B");
	mu_assert_true(rz_crypto_final(cry, large_pt + 4097, 64), "4KiB chunk 64B");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(large_expected), "4KiB len");
	mu_assert_memeq(out, large_expected, sizeof(large_expected), "4KiB chunked matches one-shot");

	rz_crypto_free(cry);
	mu_end;
}

bool test_aes_ctr_nist_vectors(void) {
	// NIST SP 800-38A F.5.1 / F.5.3 / F.5.5 (AES-128/192/256-CTR)
	static const ut8 iv[16] = {
		0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
		0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff
	};
	static const ut8 pt[64] = {
		0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
		0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
		0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
		0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
		0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11,
		0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef,
		0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17,
		0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10
	};
	static const ut8 key128[16] = {
		0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
		0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
	};
	static const ut8 ct128[64] = {
		0x87, 0x4d, 0x61, 0x91, 0xb6, 0x20, 0xe3, 0x26,
		0x1b, 0xef, 0x68, 0x64, 0x99, 0x0d, 0xb6, 0xce,
		0x98, 0x06, 0xf6, 0x6b, 0x79, 0x70, 0xfd, 0xff,
		0x86, 0x17, 0x18, 0x7b, 0xb9, 0xff, 0xfd, 0xff,
		0x5a, 0xe4, 0xdf, 0x3e, 0xdb, 0xd5, 0xd3, 0x5e,
		0x5b, 0x4f, 0x09, 0x02, 0x0d, 0xb0, 0x3e, 0xab,
		0x1e, 0x03, 0x1d, 0xda, 0x2f, 0xbe, 0x03, 0xd1,
		0x79, 0x21, 0x70, 0xa0, 0xf3, 0x00, 0x9c, 0xee
	};
	static const ut8 key192[24] = {
		0x8e, 0x73, 0xb0, 0xf7, 0xda, 0x0e, 0x64, 0x52,
		0xc8, 0x10, 0xf3, 0x2b, 0x80, 0x90, 0x79, 0xe5,
		0x62, 0xf8, 0xea, 0xd2, 0x52, 0x2c, 0x6b, 0x7b
	};
	static const ut8 ct192[64] = {
		0x1a, 0xbc, 0x93, 0x24, 0x17, 0x52, 0x1c, 0xa2,
		0x4f, 0x2b, 0x04, 0x59, 0xfe, 0x7e, 0x6e, 0x0b,
		0x09, 0x03, 0x39, 0xec, 0x0a, 0xa6, 0xfa, 0xef,
		0xd5, 0xcc, 0xc2, 0xc6, 0xf4, 0xce, 0x8e, 0x94,
		0x1e, 0x36, 0xb2, 0x6b, 0xd1, 0xeb, 0xc6, 0x70,
		0xd1, 0xbd, 0x1d, 0x66, 0x56, 0x20, 0xab, 0xf7,
		0x4f, 0x78, 0xa7, 0xf6, 0xd2, 0x98, 0x09, 0x58,
		0x5a, 0x97, 0xda, 0xec, 0x58, 0xc6, 0xb0, 0x50
	};
	static const ut8 key256[32] = {
		0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe,
		0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
		0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7,
		0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4
	};
	static const ut8 ct256[64] = {
		0x60, 0x1e, 0xc3, 0x13, 0x77, 0x57, 0x89, 0xa5,
		0xb7, 0xa7, 0xf5, 0x04, 0xbb, 0xf3, 0xd2, 0x28,
		0xf4, 0x43, 0xe3, 0xca, 0x4d, 0x62, 0xb5, 0x9a,
		0xca, 0x84, 0xe9, 0x90, 0xca, 0xca, 0xf5, 0xc5,
		0x2b, 0x09, 0x30, 0xda, 0xa2, 0x3d, 0xe9, 0x4c,
		0xe8, 0x70, 0x17, 0xba, 0x2d, 0x84, 0x98, 0x8d,
		0xdf, 0xc9, 0xc5, 0x8d, 0xb6, 0x7a, 0xad, 0xa6,
		0x13, 0xc2, 0xdd, 0x08, 0x45, 0x79, 0x41, 0xa6
	};
	static const struct {
		const ut8 *key;
		int keylen;
		const ut8 *ct;
	} cases[] = {
		{ key128, 16, ct128 },
		{ key192, 24, ct192 },
		{ key256, 32, ct256 },
	};

	RzCrypto *cry = rz_crypto_new();
	for (size_t c = 0; c < RZ_ARRAY_SIZE(cases); c++) {
		rz_crypto_reset(cry);
		mu_assert_true(rz_crypto_use(cry, "aes-ctr"), "use aes-ctr");
		mu_assert_true(rz_crypto_set_key(cry, cases[c].key, cases[c].keylen, 0, RZ_CRYPTO_DIR_ENCRYPT), "set key enc");
		mu_assert_eq(cry->h->get_key_size(cry), cases[c].keylen, "get_key_size");
		mu_assert_true(rz_crypto_set_iv(cry, iv, sizeof(iv)), "set iv");
		mu_assert_true(rz_crypto_update(cry, pt, sizeof(pt)), "encrypt");
		mu_assert_true(rz_crypto_final(cry, NULL, 0), "final");
		int out_len = 0;
		const ut8 *out = rz_crypto_get_output(cry, &out_len);
		mu_assert_eq(out_len, (int)sizeof(pt), "ct len");
		mu_assert_memeq(out, cases[c].ct, sizeof(pt), "NIST SP 800-38A ct");

		// Decrypt across unaligned streaming chunks (1, 15, 7, 41 bytes)
		rz_crypto_reset(cry);
		mu_assert_true(rz_crypto_use(cry, "aes-ctr"), "use aes-ctr dec");
		mu_assert_true(rz_crypto_set_key(cry, cases[c].key, cases[c].keylen, 0, RZ_CRYPTO_DIR_DECRYPT), "set key dec");
		mu_assert_true(rz_crypto_set_iv(cry, iv, sizeof(iv)), "set iv dec");
		mu_assert_true(rz_crypto_update(cry, cases[c].ct, 1), "chunk 1");
		mu_assert_true(rz_crypto_update(cry, cases[c].ct + 1, 15), "chunk 2");
		mu_assert_true(rz_crypto_update(cry, cases[c].ct + 16, 7), "chunk 3");
		mu_assert_true(rz_crypto_final(cry, cases[c].ct + 23, 41), "chunk 4 final");
		out = rz_crypto_get_output(cry, &out_len);
		mu_assert_eq(out_len, (int)sizeof(pt), "pt len");
		mu_assert_memeq(out, pt, sizeof(pt), "NIST SP 800-38A pt");
	}

	// Verify 128-bit big-endian counter carry/wrap from ff..ff -> 00..00
	static const ut8 wrap_iv[16] = {
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
	};
	static const ut8 zeros[32] = { 0 };
	static const ut8 expected_wrap[32] = {
		0x8a, 0xf2, 0x86, 0x01, 0x42, 0xf7, 0x86, 0xf4,
		0x09, 0x30, 0x7c, 0x1a, 0x3f, 0x7e, 0xaa, 0xac,
		0x7d, 0xf7, 0x6b, 0x0c, 0x1a, 0xb8, 0x99, 0xb3,
		0x3e, 0x42, 0xf0, 0x47, 0xb9, 0x1b, 0x54, 0x6f
	};
	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "aes-ctr"), "use aes-ctr wrap");
	mu_assert_true(rz_crypto_set_key(cry, key128, sizeof(key128), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key wrap");
	mu_assert_true(rz_crypto_set_iv(cry, wrap_iv, sizeof(wrap_iv)), "set wrap iv");
	mu_assert_true(rz_crypto_update(cry, zeros, sizeof(zeros)), "wrap update");
	int wrap_len = 0;
	const ut8 *wrap_out = rz_crypto_get_output(cry, &wrap_len);
	mu_assert_eq(wrap_len, (int)sizeof(zeros), "wrap len");
	mu_assert_memeq(wrap_out, expected_wrap, sizeof(expected_wrap), "128-bit counter wrap");

	mu_assert_streq(rz_crypto_name(RZ_CRYPTO_AES_CTR), "aes-ctr", "rz_crypto_name aes-ctr");
	rz_crypto_free(cry);
	mu_end;
}

bool test_aes_ctr_errors(void) {
	static const ut8 key[16] = { 0 };
	static const ut8 iv[16] = { 0 };
	static const ut8 msg[4] = { 1, 2, 3, 4 };

	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "aes-ctr"), "use aes-ctr");

	// Missing key / invalid key lengths
	mu_assert_false(rz_crypto_update(cry, msg, sizeof(msg)), "update before key fails");
	mu_assert_false(rz_crypto_set_key(cry, key, 15, 0, RZ_CRYPTO_DIR_ENCRYPT), "15-byte key rejected");
	mu_assert_false(rz_crypto_set_key(cry, key, 17, 0, RZ_CRYPTO_DIR_ENCRYPT), "17-byte key rejected");

	// Missing IV / invalid IV length
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "16-byte key accepted");
	mu_assert_false(rz_crypto_update(cry, msg, sizeof(msg)), "update before iv fails");
	mu_assert_false(rz_crypto_set_iv(cry, iv, 12), "12-byte iv rejected");
	mu_assert_false(rz_crypto_set_iv(cry, iv, 24), "24-byte iv rejected");

	// Invalid length and NULL buffer
	mu_assert_true(rz_crypto_set_iv(cry, iv, sizeof(iv)), "16-byte iv accepted");
	mu_assert_false(rz_crypto_update(cry, msg, -1), "negative len rejected");
	mu_assert_false(rz_crypto_update(cry, NULL, 4), "null buf with len > 0 rejected");
	mu_assert_true(rz_crypto_update(cry, NULL, 0), "zero-len update is no-op");
	mu_assert_true(rz_crypto_final(cry, NULL, 0), "zero-len final is no-op");

	rz_crypto_free(cry);
	mu_end;
}

bool test_xxtea_vectors(void) {
	static const ut8 key[16] = {
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
	};
	// 8-byte (2-word) vector
	static const ut8 pt8[8] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
	static const ut8 ct8[8] = { 0x56, 0xf7, 0x99, 0x1f, 0xe6, 0x94, 0x6d, 0x54 };

	// 20-byte (5-word) vector
	static const ut8 pt20[20] = "Hello XXTEA Rizin!!!";
	static const ut8 ct20[20] = {
		0x3e, 0x7b, 0x0f, 0xb8, 0x36, 0x31, 0xfc, 0x3a,
		0x54, 0xc3, 0x06, 0x07, 0x26, 0x14, 0x1d, 0x32,
		0x07, 0x1a, 0xca, 0x88
	};

	// Direct C API test
	ut32 key_words[4] = { 0x03020100U, 0x07060504U, 0x0b0a0908U, 0x0f0e0d0cU };
	ut32 block[2] = { 0x04030201U, 0x08070605U };
	mu_assert_true(rz_xxtea_encrypt(block, 2, key_words), "rz_xxtea_encrypt 2 words");
	mu_assert_eq(block[0], 0x1f99f756U, "word 0 encrypted");
	mu_assert_eq(block[1], 0x546d94e6U, "word 1 encrypted");
	mu_assert_true(rz_xxtea_decrypt(block, 2, key_words), "rz_xxtea_decrypt 2 words");
	mu_assert_eq(block[0], 0x04030201U, "word 0 decrypted");
	mu_assert_eq(block[1], 0x08070605U, "word 1 decrypted");

	// Plugin API: 8-byte single-shot encrypt/decrypt
	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "xxtea"), "use xxtea");
	mu_assert_eq(cry->h->get_key_size(cry), 0, "key size 0 before set_key");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key enc");
	mu_assert_eq(cry->h->get_key_size(cry), 16, "key size 16 after set_key");
	mu_assert_true(rz_crypto_final(cry, pt8, sizeof(pt8)), "encrypt 8B");
	int out_len = 0;
	const ut8 *out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(ct8), "8B ct len");
	mu_assert_memeq(out, ct8, sizeof(ct8), "8B ct match");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xxtea"), "use xxtea dec");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_DECRYPT), "set key dec");
	mu_assert_true(rz_crypto_update(cry, ct8, sizeof(ct8)), "update 8B ct");
	mu_assert_true(rz_crypto_final(cry, NULL, 0), "final 8B ct");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(pt8), "8B pt len");
	mu_assert_memeq(out, pt8, sizeof(pt8), "8B pt match");

	// Chunked buffering across arbitrary boundaries (3 + 5 + 12 = 20B) and >64B buffer growth
	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xxtea"), "use xxtea chunked");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key chunked");
	mu_assert_true(rz_crypto_update(cry, pt20, 3), "chunk 3B");
	mu_assert_true(rz_crypto_update(cry, pt20 + 3, 5), "chunk 5B");
	mu_assert_true(rz_crypto_update(cry, pt20 + 8, 12), "chunk 12B");
	mu_assert_true(rz_crypto_final(cry, NULL, 0), "final 20B");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(ct20), "20B ct len");
	mu_assert_memeq(out, ct20, sizeof(ct20), "20B ct match");

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xxtea"), "use xxtea 20B dec");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_DECRYPT), "set key 20B dec");
	mu_assert_true(rz_crypto_update(cry, ct20, 11), "dec chunk 11B");
	mu_assert_true(rz_crypto_final(cry, ct20 + 11, 9), "dec final 9B");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(pt20), "20B pt len");
	mu_assert_memeq(out, pt20, sizeof(pt20), "20B pt match");

	// Multi-block buffer growth (>64B initial cap: 128B round-trip)
	ut8 large_pt[128];
	for (size_t i = 0; i < sizeof(large_pt); i++) {
		large_pt[i] = (ut8)i;
	}
	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xxtea"), "use xxtea 128B enc");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "set key 128B");
	mu_assert_true(rz_crypto_update(cry, large_pt, 48), "enc 48B");
	mu_assert_true(rz_crypto_update(cry, large_pt + 48, 80), "enc 80B");
	mu_assert_true(rz_crypto_final(cry, NULL, 0), "final 128B");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(large_pt), "128B ct len");
	ut8 large_ct[128];
	memcpy(large_ct, out, sizeof(large_ct));

	rz_crypto_reset(cry);
	mu_assert_true(rz_crypto_use(cry, "xxtea"), "use xxtea 128B dec");
	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_DECRYPT), "set key 128B dec");
	mu_assert_true(rz_crypto_final(cry, large_ct, sizeof(large_ct)), "dec 128B");
	out = rz_crypto_get_output(cry, &out_len);
	mu_assert_eq(out_len, (int)sizeof(large_pt), "128B pt len");
	mu_assert_memeq(out, large_pt, sizeof(large_pt), "128B round-trip");

	mu_assert_streq(rz_crypto_name(RZ_CRYPTO_XXTEA), "xxtea", "rz_crypto_name xxtea");
	rz_crypto_free(cry);
	mu_end;
}

bool test_xxtea_errors(void) {
	static const ut8 key[16] = { 0 };
	static const ut8 msg[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
	ut32 word[1] = { 0x12345678U };
	ut32 k[4] = { 0 };

	// Direct API invalid lengths
	mu_assert_false(rz_xxtea_encrypt(word, 1, k), "encrypt n=1 rejected");
	mu_assert_false(rz_xxtea_decrypt(word, 1, k), "decrypt n=1 rejected");

	RzCrypto *cry = rz_crypto_new();
	mu_assert_true(rz_crypto_use(cry, "xxtea"), "use xxtea");

	// Missing key / wrong key lengths
	mu_assert_false(rz_crypto_update(cry, msg, sizeof(msg)), "update without key fails");
	mu_assert_false(rz_crypto_final(cry, msg, sizeof(msg)), "final without key fails");
	mu_assert_false(rz_crypto_set_key(cry, key, 15, 0, RZ_CRYPTO_DIR_ENCRYPT), "15-byte key rejected");
	mu_assert_false(rz_crypto_set_key(cry, key, 17, 0, RZ_CRYPTO_DIR_ENCRYPT), "17-byte key rejected");

	mu_assert_true(rz_crypto_set_key(cry, key, sizeof(key), 0, RZ_CRYPTO_DIR_ENCRYPT), "16-byte key accepted");
	mu_assert_false(rz_crypto_update(cry, msg, -1), "negative len update rejected");
	mu_assert_false(rz_crypto_update(cry, NULL, 8), "null buf update rejected");
	mu_assert_true(rz_crypto_update(cry, NULL, 0), "zero-len update is no-op");
	mu_assert_false(rz_crypto_final(cry, msg, -1), "negative len final rejected");
	mu_assert_false(rz_crypto_final(cry, NULL, 8), "null buf final rejected");

	// Too short (<8B) or unaligned (not multiple of 4B)
	mu_assert_false(rz_crypto_final(cry, NULL, 0), "0-byte message rejected");
	mu_assert_false(rz_crypto_final(cry, msg, 4), "4-byte message rejected");
	mu_assert_false(rz_crypto_final(cry, msg, 7), "7-byte message rejected");

	rz_crypto_free(cry);
	mu_end;
}

bool all_tests() {
	mu_run_test(test_use);
	mu_run_test(test_multi_use);
	mu_run_test(test_base16_decrypt_unterminated);
	mu_run_test(test_base16_decrypt_odd);
	mu_run_test(test_base64_decrypt_single_pad);
	mu_run_test(test_base91_bounds);
	mu_run_test(test_rc2_bounds);
	mu_run_test(test_aes_cbc_short_input_iv);
	mu_run_test(test_punycode_bounds);
	mu_run_test(test_crypto_shift_ub_ciphers);
	mu_run_test(test_chacha20_rfc8439);
	mu_run_test(test_chacha20_errors);
	mu_run_test(test_xchacha20_draft);
	mu_run_test(test_xchacha20_errors);
	mu_run_test(test_xchacha20_streaming_boundaries);
	mu_run_test(test_salsa20_vectors);
	mu_run_test(test_xsalsa20_vectors);
	mu_run_test(test_salsa20_errors);
	mu_run_test(test_xsalsa20_streaming_boundaries);
	mu_run_test(test_aes_ctr_nist_vectors);
	mu_run_test(test_aes_ctr_errors);
	mu_run_test(test_xxtea_vectors);
	mu_run_test(test_xxtea_errors);
	return tests_passed != tests_run;
}

mu_main(all_tests)
