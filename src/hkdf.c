/*
 *  Copyright 2014-2022 The GmSSL Project. All Rights Reserved.
 *
 *  Licensed under the Apache License, Version 2.0 (the License); you may
 *  not use this file except in compliance with the License.
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 */



#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <gmssl/sm3.h>
#include <gmssl/hmac.h>
#include <gmssl/mem.h>
#include <gmssl/error.h>

/*

HKDF-Extract(salt, IKM) -> PRK

	salt optional, len(salt) == hash_len is recommended
	IKM input key material
	PRK output pseudorandom key, len(PRK) = hashLen

	PRK = HMAC_hash(salt, IKM)
	salt as key?


HKDF-Expand(PRK, info, L) -> OKM
	info optional
	L output length, L <= 255 * hashLen
	OKM output key


	N = (L + hashLen - 1)//hashLen
	T = T(1) || T(2) || ... | T(N)
	OKM = T[0..L-1]

	T(0) = empty string (len = 0)
	T(1) = HMAC_hash(PRK, T(0) | info | 0x01)
	T(2) = HMAC_hash(PRK, T(1) | info | 0x02)
	T(3) = HMAC_hash(PRK, T(2) | info | 0x03)
	...


*/

int hkdf_extract(const DIGEST *digest, const uint8_t *salt, size_t saltlen,
	const uint8_t *ikm, size_t ikmlen,
	uint8_t *prk, size_t *prklen)
{
	HMAC_CTX hmac_ctx;

	if (!salt || saltlen == 0) {
		uint8_t zeros[DIGEST_MAX_SIZE] = {0};
		if (hmac_init(&hmac_ctx, digest, zeros, digest->digest_size) != 1) {
			error_print();
			return -1;
		}
	} else {
		if (hmac_init(&hmac_ctx, digest, salt, saltlen) != 1) {
			error_print();
			return -1;
		}
	}

	if (hmac_update(&hmac_ctx, ikm, ikmlen) != 1
		|| hmac_finish(&hmac_ctx, prk, prklen) != 1) {
		error_print();
		return -1;
	}
	return 1;
}

int hkdf_expand(const DIGEST *digest, const uint8_t *prk, size_t prklen,
	const uint8_t *opt_info, size_t opt_infolen,
	size_t L, uint8_t *okm)
{
	int ret = -1;
	HMAC_CTX hmac_ctx;
	HMAC_CTX ctx_tmpl;
	int multi;
	uint8_t T[HMAC_MAX_SIZE];
	uint8_t counter = 0x01;
	size_t len = 0;

	if (!L) {
		return 1;
	}
	// Each output block starts with the same inner and outer HMAC states.
	if (hmac_init(&hmac_ctx, digest, prk, prklen) != 1) {
		error_print();
		return -1;
	}
	multi = L > digest->digest_size;
	if (multi) {
		ctx_tmpl = hmac_ctx;
	}
	while (L > 0) {
		if (counter == 0) {
			error_print();
			goto end;
		}
		if (len) {
			hmac_ctx = ctx_tmpl;
		}
		if ((len && hmac_update(&hmac_ctx, T, len) != 1)
			|| hmac_update(&hmac_ctx, opt_info, opt_infolen) < 0
			|| hmac_update(&hmac_ctx, &counter, 1) != 1
			|| hmac_finish(&hmac_ctx, T, &len) != 1) {
			error_print();
			goto end;
		}
		counter++;
		if (len > L) {
			len = L;
		}
		memcpy(okm, T, len);
		okm += len;
		L -= len;
	}
	ret = 1;
end:
	// hmac_finish clears its working context on success.
	if (ret != 1) gmssl_secure_clear(&hmac_ctx, sizeof(hmac_ctx));
	if (multi) gmssl_secure_clear(&ctx_tmpl, sizeof(ctx_tmpl));
	gmssl_secure_clear(T, sizeof(T));
	return ret;
}

int sm3_hkdf_extract(const uint8_t *salt, size_t saltlen,
	const uint8_t *ikm, size_t ikmlen,
	uint8_t prk[32])
{
	SM3_HMAC_CTX hmac_ctx;

	if (!salt || saltlen == 0) {
		uint8_t zeros[SM3_HMAC_SIZE] = {0};
		sm3_hmac_init(&hmac_ctx, zeros, SM3_HMAC_SIZE);
	} else {
		sm3_hmac_init(&hmac_ctx, salt, saltlen);
	}

	sm3_hmac_update(&hmac_ctx, ikm, ikmlen);
	sm3_hmac_finish(&hmac_ctx, prk);
	return 1;
}

// the expand can only be called once, if we want to expand multi times, the API should be changed
int sm3_hkdf_expand(const uint8_t prk[32],
	const uint8_t *opt_info, size_t opt_infolen,
	size_t L, uint8_t *okm)
{
	SM3_HMAC_CTX hmac_ctx;
	uint8_t T[SM3_HMAC_SIZE];
	uint8_t counter = 0x01;

	if (L > SM3_HMAC_SIZE) {
		return hkdf_expand(DIGEST_sm3(), prk, SM3_HMAC_SIZE, opt_info, opt_infolen, L, okm);
	}
	if (L > 0) {
		sm3_hmac_init(&hmac_ctx, prk, SM3_HMAC_SIZE);
		sm3_hmac_update(&hmac_ctx, opt_info, opt_infolen);
		sm3_hmac_update(&hmac_ctx, &counter, 1);
		sm3_hmac_finish(&hmac_ctx, T);
		memcpy(okm, T, L);
		gmssl_secure_clear(&hmac_ctx, sizeof(hmac_ctx));
		gmssl_secure_clear(T, sizeof(T));
	}
	return 1;
}
