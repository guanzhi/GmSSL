/*
 *  Copyright 2014-2024 The GmSSL Project. All Rights Reserved.
 *
 *  Licensed under the Apache License, Version 2.0 (the License); you may
 *  not use this file except in compliance with the License.
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <gmssl/asn1.h>
#include <gmssl/rand.h>
#include <gmssl/error.h>
#include <gmssl/sm2.h>
#include <gmssl/sm2_z256.h>
#include <gmssl/pkcs8.h>


static int test_sm2_signature(void)
{
	SM2_SIGNATURE sig;
	uint8_t buf[512];
	uint8_t *p = buf;
	const uint8_t *cp = buf;
	size_t len = 0;

	// MinLen
	memset(&sig, 0x00, sizeof(sig));
	cp = p = buf; len = 0;
	if (sm2_signature_to_der(&sig, &p, &len) != 1) {
		error_print();
		return -1;
	}
	format_print(stderr, 0, 4, "SM2_MIN_SIGNATURE_SIZE: %zu\n", len);
	format_bytes(stderr, 0, 4, "", buf, len);
	sm2_signature_print(stderr, 0, 4, "signature", buf, len);
	if (len != SM2_MIN_SIGNATURE_SIZE) {
		error_print();
		return -1;
	}
	if (sm2_signature_from_der(&sig, &cp, &len) != 1
		|| asn1_length_is_zero(len) != 1) {
		error_print();
		return -1;
	}


	// MaxLen
	memset(&sig, 0x80, sizeof(sig));
	cp = p = buf; len = 0;
	if (sm2_signature_to_der(&sig, &p, &len) != 1) {
		error_print();
		return -1;
	}
	format_print(stderr, 0, 4, "SM2_MAX_SIGNATURE_SIZE: %zu\n", len);
	format_bytes(stderr, 0, 4, "", buf, len);
	sm2_signature_print(stderr, 0, 4, "signature", buf, len);
	if (len != SM2_MAX_SIGNATURE_SIZE) {
		error_print();
		return -1;
	}
	if (sm2_signature_from_der(&sig, &cp, &len) != 1
		|| asn1_length_is_zero(len) != 1) {
		error_print();
		return -1;
	}

	printf("%s() ok\n", __FUNCTION__);
	return 1;
}

#define TEST_COUNT 20

static int test_sm2_do_sign(void)
{
	SM2_KEY sm2_key;
	uint8_t dgst[32];
	SM2_SIGNATURE sig;
	size_t i;

	for (i = 0; i < TEST_COUNT; i++) {

		if (sm2_key_generate(&sm2_key) != 1) {
			error_print();
			return -1;
		}
		rand_bytes(dgst, 32);

		if (sm2_do_sign(&sm2_key, dgst, &sig) != 1) {
			error_print();
			return -1;
		}
		if (sm2_do_verify(&sm2_key, dgst, &sig) != 1) {
			error_print();
			return -1;
		}
	}

	printf("%s() ok\n", __FUNCTION__);
	return 1;
}

static void order_minus(sm2_z256_t r, uint64_t c)
{
	sm2_z256_t t;

	sm2_z256_set_zero(t);
	t[0] = c;
	sm2_z256_sub(r, sm2_z256_order(), t);
}

// dgst = r - x mod n, with x the x-coordinate of R
static void digest_from_point(uint8_t dgst[32], const sm2_z256_t r, const SM2_Z256_POINT *R)
{
	sm2_z256_t x;

	sm2_z256_point_get_xy(R, x, NULL);
	if (sm2_z256_cmp(x, sm2_z256_order()) >= 0) {
		sm2_z256_sub(x, x, sm2_z256_order());
	}
	sm2_z256_modn_sub(x, r, x);
	sm2_z256_to_bytes(x, dgst);
}

static int check_verify_result(const SM2_KEY *key, const uint8_t dgst[32],
	const SM2_SIGNATURE *sig, int expected)
{
	SM2_VERIFY_CTX ctx;
	uint8_t der[SM2_MAX_SIGNATURE_SIZE];
	uint8_t *p = der;
	size_t len = 0;

	return sm2_verify_init(&ctx, key, NULL, 0) == 1
		&& sm2_signature_to_der(sig, &p, &len) == 1
		&& sm2_do_verify(key, dgst, sig) == expected
		&& sm2_fast_verify(ctx.public_point_table, dgst, sig) == expected
		&& sm2_verify(key, dgst, der, len) == expected;
}

// For s = n - 70, sm2_z256_point_mul_generator used to return the point at infinity, so
// sm2_do_verify computed [t]P instead of [s]G + [t]P. Build the digests for both sums with
// sm2_z256_point_mul, only the one for [s]G + [t]P is valid.
static int test_sm2_verify_near_order(void)
{
	SM2_KEY key;
	sm2_z256_t d;
	SM2_SIGNATURE sig;
	SM2_Z256_POINT G;
	SM2_Z256_POINT R;
	SM2_Z256_POINT T;
	sm2_z256_t r;
	sm2_z256_t s;
	sm2_z256_t t;
	uint8_t dgst[32];

	sm2_z256_from_hex(d, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
	if (sm2_key_set_private_key(&key, d) != 1) {
		error_print();
		return -1;
	}
	sm2_z256_from_hex(r, "1111111111111111111111111111111111111111111111111111111111111111");
	order_minus(s, 70);
	sm2_z256_modn_add(t, r, s);
	sm2_z256_to_bytes(r, sig.r);
	sm2_z256_to_bytes(s, sig.s);

	sm2_z256_point_mul_generator(&G, sm2_z256_one());
	sm2_z256_point_mul(&R, s, &G);
	sm2_z256_point_mul(&T, t, &key.public_key);
	sm2_z256_point_add(&R, &R, &T);
	digest_from_point(dgst, r, &R);
	if (!check_verify_result(&key, dgst, &sig, 1)) {
		error_print();
		return -1;
	}

	digest_from_point(dgst, r, &T);
	if (!check_verify_result(&key, dgst, &sig, -1)) {
		error_print();
		return -1;
	}

	printf("%s() ok\n", __FUNCTION__);
	return 1;
}

static int test_sm2_fast_sign(void)
{
	SM2_KEY sm2_key;
	sm2_z256_t fast_private;
	SM2_SIGN_PRE_COMP pre_comp[32];
	uint8_t dgst[32];
	SM2_SIGNATURE sig;
	size_t i;

	if (sm2_key_generate(&sm2_key) != 1) {
		error_print();
		return -1;
	}
	if (sm2_fast_sign_compute_key(&sm2_key, fast_private) != 1) {
		error_print();
		return -1;
	}
	if (sm2_fast_sign_pre_compute(pre_comp) != 1) {
		error_print();
		return -1;
	}
	rand_bytes(dgst, sizeof(dgst));

	for (i = 0; i < TEST_COUNT && i < sizeof(pre_comp)/sizeof(pre_comp[0]); i++) {

		if (sm2_fast_sign(fast_private, &pre_comp[i], dgst, &sig) != 1) {
			error_print();
			return -1;
		}

		if (sm2_do_verify(&sm2_key, dgst, &sig) != 1) {
			error_print();
			return -1;
		}
	}

	printf("%s() ok\n", __FUNCTION__);
	return 1;
}

static int test_sm2_sign(void)
{
	SM2_KEY sm2_key;
	uint8_t dgst[32];
	uint8_t sig[SM2_MAX_SIGNATURE_SIZE];
	size_t siglen;
	size_t i;

	for (i = 0; i < TEST_COUNT; i++) {

		if (sm2_key_generate(&sm2_key) != 1) {
			error_print();
			return -1;
		}
		rand_bytes(dgst, 32);

		if (sm2_sign(&sm2_key, dgst, sig, &siglen) != 1) {
			error_print();
			return -1;
		}
		if (sm2_verify(&sm2_key, dgst, sig, siglen) != 1) {
			error_print();
			return -1;
		}
	}

	printf("%s() ok\n", __FUNCTION__);
	return 1;
}

static int speed_sm2_sign_ctx(void)
{
	SM2_KEY sm2_key;
	SM2_SIGN_CTX sign_ctx;
	uint8_t msg[64 - 32 - 8];
	uint8_t sig[SM2_MAX_SIGNATURE_SIZE];
	size_t siglen;
	clock_t start, end;
	double seconds;
	int i;

	sm2_key_generate(&sm2_key);

	if (sm2_sign_init(&sign_ctx, &sm2_key, SM2_DEFAULT_ID, strlen(SM2_DEFAULT_ID)) != 1) {
		error_print();
		return -1;
	}

	start = clock();
	for (i = 0; i < 4096; i++) {

		if (sm2_sign_update(&sign_ctx, msg, sizeof(msg)) != 1) {
			error_print();
			return -1;
		}
		if (sm2_sign_finish(&sign_ctx, sig, &siglen) != 1) {
			error_print();
			return -1;
		}

		sm2_sign_reset(&sign_ctx);
	}
	end = clock();
	seconds = (double)(end - start)/CLOCKS_PER_SEC;

	printf("%s: %f signs per second\n", __FUNCTION__, 4096/seconds);
	return 1;
}

static int test_sm2_sign_ctx(void)
{
	int ret;
	SM2_KEY sm2_key;
	SM2_SIGN_CTX sign_ctx;
	SM2_VERIFY_CTX verify_ctx;
	uint8_t msg[] = "Hello World!";
	uint8_t sig[SM2_MAX_SIGNATURE_SIZE] = {0};
	size_t siglen;

	if (sm2_key_generate(&sm2_key) != 1) {
		error_print();
		return -1;
	}
	sm2_key_print(stderr, 0, 4, "SM2_KEY", &sm2_key);

	if (sm2_sign_init(&sign_ctx, &sm2_key, SM2_DEFAULT_ID, SM2_DEFAULT_ID_LENGTH) != 1
		|| sm2_sign_update(&sign_ctx, msg, sizeof(msg)) != 1
		|| sm2_sign_finish(&sign_ctx, sig, &siglen) != 1) {
		error_print();
		return -1;
	}
	format_bytes(stderr, 0, 4, "signature", sig, siglen);
	sm2_signature_print(stderr, 0, 4, "signature", sig, siglen);

	if (sm2_verify_init(&verify_ctx, &sm2_key, SM2_DEFAULT_ID, SM2_DEFAULT_ID_LENGTH) != 1
		|| sm2_verify_update(&verify_ctx, msg, sizeof(msg)) != 1
		|| (ret = sm2_verify_finish(&verify_ctx, sig, siglen)) != 1) {
		error_print();
		return -1;
	}
	format_print(stderr, 0, 4, "verification: %s\n", ret ? "success" : "failed");

	// FIXME: add some test vectors that can not pass verificate 			
	printf("%s() ok\n", __FUNCTION__);
	return 1;
}

static int test_sm2_sign_reset(void)
{
	SM2_KEY sm2_key;
	SM2_SIGN_CTX sign_ctx;
	SM2_VERIFY_CTX vrfy_ctx;
	uint8_t msg[64];
	uint8_t sig[SM2_MAX_SIGNATURE_SIZE];
	size_t siglen;

	if (sm2_key_generate(&sm2_key) != 1) {
		error_print();
		return -1;
	}

	// init sign_ctx and sign a message
	rand_bytes(msg, sizeof(msg));

	if (sm2_sign_init(&sign_ctx, &sm2_key, SM2_DEFAULT_ID, SM2_DEFAULT_ID_LENGTH) != 1) {
		error_print();
		return -1;
	}
	if (sm2_sign_update(&sign_ctx, msg, sizeof(msg)) != 1) {
		error_print();
		return -1;
	}
	if (sm2_sign_finish(&sign_ctx, sig, &siglen) != 1) {
		error_print();
		return -1;
	}

	// reset sign_ctx and sign another message
	rand_bytes(msg, sizeof(msg));

	if (sm2_sign_reset(&sign_ctx) != 1) {
		error_print();
		return -1;
	}
	if (sm2_sign_update(&sign_ctx, msg, sizeof(msg)) != 1) {
		error_print();
		return -1;
	}
	if (sm2_sign_finish(&sign_ctx, sig, &siglen) != 1) {
		error_print();
		return -1;
	}

	// verify, check whether reset works
	if (sm2_verify_init(&vrfy_ctx, &sm2_key, SM2_DEFAULT_ID, SM2_DEFAULT_ID_LENGTH) != 1) {
		error_print();
		return -1;
	}
	if (sm2_verify_update(&vrfy_ctx, msg, sizeof(msg)) != 1) {
		error_print();
		return -1;
	}
	if (sm2_verify_finish(&vrfy_ctx, sig, siglen) != 1) {
		format_bytes(stderr, 0, 4, "signature", sig, siglen);
		error_print();
		return -1;
	}

	// reset ctx and verify again
	if (sm2_verify_reset(&vrfy_ctx) != 1) {
		error_print();
		return -1;
	}
	if (sm2_verify_update(&vrfy_ctx, msg, sizeof(msg)) != 1) {
		error_print();
		return -1;
	}
	if (sm2_verify_finish(&vrfy_ctx, sig, siglen) != 1) {
		format_bytes(stderr, 0, 4, "signature", sig, siglen);
		error_print();
		return -1;
	}

	printf("%s() ok\n", __FUNCTION__);
	return 1;
}

// With s = -r * d / (1 + d) and t = r + s, [s]G + [t]P is the point at infinity.
// sm2_do_verify used to take x = 0 for it, so (r, s) was accepted when e = r.
static int test_sm2_verify_infinity(void)
{
	SM2_KEY sm2_key;
	SM2_VERIFY_CTX verify_ctx;
	SM2_SIGNATURE sig;
	uint8_t sigbuf[SM2_MAX_SIGNATURE_SIZE];
	uint8_t *p = sigbuf;
	size_t siglen = 0;
	uint8_t dgst[32];
	SM2_Z256_POINT R;
	sm2_z256_t d;
	sm2_z256_t r;
	sm2_z256_t s;
	sm2_z256_t t;

	sm2_z256_from_hex(d, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
	sm2_z256_from_hex(r, "2222222222222222222222222222222222222222222222222222222222222222");
	if (sm2_key_set_private_key(&sm2_key, d) != 1) {
		error_print();
		return -1;
	}

	sm2_z256_modn_add(t, d, sm2_z256_one());
	sm2_z256_modn_inv(t, t);
	sm2_z256_modn_mul(s, r, d);
	sm2_z256_modn_mul(s, s, t);
	sm2_z256_modn_neg(s, s);

	// make sure that [s]G + [t]P is the point at infinity
	sm2_z256_modn_add(t, r, s);
	sm2_z256_point_mul_sum(&R, t, &sm2_key.public_key, s);
	if (sm2_z256_point_is_at_infinity(&R) != 1) {
		error_print();
		return -1;
	}

	sm2_z256_to_bytes(r, dgst);
	sm2_z256_to_bytes(r, sig.r);
	sm2_z256_to_bytes(s, sig.s);
	if (sm2_signature_to_der(&sig, &p, &siglen) != 1
		|| sm2_verify_init(&verify_ctx, &sm2_key, NULL, 0) != 1) {
		error_print();
		return -1;
	}
	if (sm2_do_verify(&sm2_key, dgst, &sig) != -1) {
		error_print();
		return -1;
	}
	if (sm2_fast_verify(verify_ctx.public_point_table, dgst, &sig) != -1) {
		error_print();
		return -1;
	}
	if (sm2_verify(&sm2_key, dgst, sigbuf, siglen) != -1) {
		error_print();
		return -1;
	}

	printf("%s() ok\n", __FUNCTION__);
	return 1;
}

int main(void)
{
	if (test_sm2_signature() != 1) goto err;
	if (test_sm2_do_sign() != 1) goto err;
	if (test_sm2_verify_near_order() != 1) goto err;
	if (test_sm2_fast_sign() != 1) goto err;
	if (test_sm2_sign() != 1) goto err;
	if (test_sm2_sign_ctx() != 1) goto err;
	if (test_sm2_sign_reset() != 1) goto err;
	if (test_sm2_verify_infinity() != 1) goto err;
#if ENABLE_TEST_SPEED
	if (speed_sm2_sign_ctx() != 1) goto err;
#endif
	printf("%s all tests passed\n", __FILE__);
	return 0;
err:
	error_print();
	return -1;
}

