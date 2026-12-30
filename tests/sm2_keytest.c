/*
 *  Copyright 2014-2022 The GmSSL Project. All Rights Reserved.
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
#include <gmssl/error.h>
#include <gmssl/sm2.h>
#include <gmssl/pkcs8.h>


static int test_sm2_private_key_from_der_invalid(void)
{
	// ECPrivateKey with private key 1 and named SM2 parameters.
	uint8_t der[160] = { 0x30, 49, 0x02, 1, 1, 0x04, 32,
		[38] = 1, 0xa0, 10, 0x06, 8, 0x2a, 0x81, 0x1c, 0xcf, 0x55, 1, 0x82, 0x2d };
	const uint8_t *cp;
	size_t len;
	size_t i;
	SM2_KEY sm2_key;
	SM2_KEY other_key;
	SM2_KEY saved;
	uint8_t point[65];

	// NULL key
	len = 2 + der[1];
	cp = der;
	if (sm2_private_key_from_der(NULL, &cp, &len) != -1) {
		error_print();
		return -1;
	}

	// the attached public key is not [d]G, the object is not modified
	if (sm2_key_generate(&sm2_key) != 1
		|| sm2_key_generate(&other_key) != 1) {
		error_print();
		return -1;
	}
	sm2_z256_point_to_uncompressed_octets(&other_key.public_key, point);
	i = 2 + der[1];
	der[i++] = 0xa1;
	der[i++] = 68;
	der[i++] = 0x03;
	der[i++] = 66;
	der[i++] = 0x00;
	memcpy(der + i, point, 65);
	i += 65;
	der[1] = (uint8_t)(i - 2);
	saved = sm2_key;
	cp = der;
	len = i;
	if (sm2_private_key_from_der(&sm2_key, &cp, &len) != -1
		|| memcmp(&sm2_key, &saved, sizeof(sm2_key)) != 0) {
		error_print();
		return -1;
	}

	printf("%s() ok\n", __FUNCTION__);
	return 1;
}

static int test_sm2_private_key(void)
{
	SM2_KEY sm2_key;
	SM2_KEY tmp_key;
	uint8_t buf[SM2_PRIVATE_KEY_BUF_SIZE];
	uint8_t *p = buf;
	const uint8_t *cp = buf;
	size_t len = 0;
	const uint8_t *d;
	size_t dlen;

	if (sm2_key_generate(&sm2_key) != 1) {
		error_print();
		return -1;
	}
	sm2_key_print(stderr, 0, 4, "sm2_key", &sm2_key);

	if (sm2_private_key_to_der(&sm2_key, &p, &len) != 1) {
		error_print();
		return -1;
	}
	format_bytes(stderr, 0, 4, "ECPrivateKey", buf, len);
	format_print(stderr, 0, 4, "#define SM2_PRIVATE_KEY_DEFAULT_SIZE %zu\n", len);
	if (sm2_private_key_from_der(&tmp_key, &cp, &len) != 1
		|| asn1_length_is_zero(len) != 1) {
		error_print();
		return -1;
	}

	if (memcmp(&tmp_key, &sm2_key, SM2_PRIVATE_KEY_SIZE) != 0) {
		error_print();
		return -1;
	}

	cp = p = buf; len = 0;
	memset(&tmp_key, 0, sizeof(tmp_key));
	if (sm2_private_key_to_der(&sm2_key, &p, &len) != 1
		|| asn1_sequence_from_der(&d, &dlen, &cp, &len) != 1
		|| asn1_length_is_zero(len) != 1) {
		error_print();
		return -1;
	}
	sm2_private_key_print(stderr, 0, 4, "ECPrivateKey", d, dlen);

	printf("%s() ok\n", __FUNCTION__);
	return 1;
}

static int test_sm2_private_key_info(void)
{
	uint8_t buf[512];
	uint8_t *p = buf;
	const uint8_t *cp = buf;
	size_t len = 0;
	const uint8_t *d;
	size_t dlen;

	SM2_KEY sm2_key;
	SM2_KEY tmp_key;
	const uint8_t *attrs;
	size_t attrs_len;

	if (sm2_key_generate(&sm2_key) != 1) {
		error_print();
		return -1;
	}
	sm2_key_print(stderr, 0, 4, "SM2_KEY", &sm2_key);

	if (sm2_private_key_info_to_der(&sm2_key, &p, &len) != 1) {
		error_print();
		return -1;
	}
	format_bytes(stderr, 0, 4, "PrivateKeyInfo", buf, len);
	format_print(stderr, 0, 4, "sizeof(PrivateKeyInfo): %zu\n", len);
	if (asn1_sequence_from_der(&d, &dlen, &cp, &len) != 1
		|| asn1_length_is_zero(len) != 1) {
		error_print();
		return -1;
	}
	sm2_private_key_info_print(stderr, 0, 4, "PrivateKeyInfo", d, dlen);

	cp = p = buf; len = 0;
	if (sm2_private_key_info_to_der(&sm2_key, &p, &len) != 1) {
		error_print();
		return -1;
	}
	if (sm2_private_key_info_from_der(&tmp_key, &attrs, &attrs_len, &cp, &len) != 1
		|| asn1_length_is_zero(len) != 1
		|| memcmp(&tmp_key, &sm2_key, sizeof(SM2_KEY)) != 0) {
		error_print();
		return -1;
	}

	printf("%s() ok\n", __FUNCTION__);
	return 1;
}

static int test_sm2_enced_private_key_info(void)
{
	uint8_t buf[512];
	uint8_t *p = buf;
	const uint8_t *cp = buf;
	size_t len = 0;
	const uint8_t *d;
	size_t dlen;

	SM2_KEY sm2_key;
	SM2_KEY tmp_key;
	const uint8_t *attrs;
	size_t attrs_len;
	const char *pass = "Password";

	if (sm2_key_generate(&sm2_key) != 1) {
		error_print();
		return -1;
	}
	sm2_key_print(stderr, 0, 4, "SM2_KEY", &sm2_key);

	if (sm2_private_key_info_encrypt_to_der(&sm2_key, pass, &p, &len) != 1) {
		error_print();
		return -1;
	}
	format_bytes(stderr, 0, 4, "EncryptedPrivateKeyInfo", buf, len);
	format_print(stderr, 0, 4, "sizeof(EncryptedPrivateKeyInfo): %zu\n", len);
	if (asn1_sequence_from_der(&d, &dlen, &cp, &len) != 1
		|| asn1_length_is_zero(len) != 1) {
		error_print();
		return -1;
	}
	pkcs8_enced_private_key_info_print(stderr, 0, 4, "EncryptedPrivateKeyInfo", d, dlen);


	cp = p = buf; len = 0;
	if (sm2_private_key_info_encrypt_to_der(&sm2_key, pass, &p, &len) != 1) {
		error_print();
		return -1;
	}
	if (sm2_private_key_info_decrypt_from_der(&tmp_key, &attrs, &attrs_len, pass, &cp, &len) != 1
		|| asn1_length_is_zero(len) != 1
		|| memcmp(&tmp_key, &sm2_key, sizeof(SM2_KEY)) != 0) {
		error_print();
		return -1;
	}

	printf("%s() ok\n", __FUNCTION__);
	return 1;
}


static int test_sm2_invalid_public_key(void)
{
	SM2_KEY sm2_key;
	SM2_KEY pub_key;
	uint8_t points[2][65] = { { 0x04 }, { 0x04 } };
	uint8_t secret[32];
	uint8_t buf[256];
	uint8_t *p;
	const uint8_t *cp;
	size_t len;
	size_t i;

	// points[0] is 04 || 0^64, points[1] is 04 || p || 5a..5a
	sm2_z256_to_bytes(sm2_z256_prime(), points[1] + 1);
	memset(points[1] + 33, 0x5a, 32);

	if (sm2_key_generate(&sm2_key) != 1) {
		error_print();
		return -1;
	}

	for (i = 0; i < 2; i++) {
		// BIT STRING
		cp = p = buf; len = 0;
		if (asn1_bit_octets_to_der(points[i], sizeof(points[i]), &p, &len) != 1) {
			error_print();
			return -1;
		}
		memset(&pub_key, 0, sizeof(pub_key));
		if (sm2_public_key_from_der(&pub_key, &cp, &len) != -1) {
			error_print();
			return -1;
		}

		// SubjectPublicKeyInfo, the last 65 bytes are the public key
		cp = p = buf; len = 0;
		if (sm2_public_key_info_to_der(&sm2_key, &p, &len) != 1) {
			error_print();
			return -1;
		}
		memcpy(buf + len - 65, points[i], 65);
		memset(&pub_key, 0, sizeof(pub_key));
		if (sm2_public_key_info_from_der(&pub_key, &cp, &len) != -1) {
			error_print();
			return -1;
		}

		// peer public key of ECDH
		if (sm2_ecdh(&sm2_key, points[i], secret) != -1) {
			error_print();
			return -1;
		}
	}

	printf("%s() ok\n", __FUNCTION__);
	return 1;
}

static int test_sm2_key_set_public_key(void)
{
	SM2_KEY sm2_key;
	SM2_KEY pub_key;
	SM2_Z256_POINT P[4];
	uint8_t x_bytes[32] = {0};
	size_t i;

	if (sm2_key_generate(&sm2_key) != 1) {
		error_print();
		return -1;
	}

	// the point at infinity
	sm2_z256_point_set_infinity(&P[0]);
	// the point at infinity with Z = p instead of 0
	sm2_z256_point_set_infinity(&P[1]);
	sm2_z256_copy(P[1].Z, sm2_z256_prime());
	// not on the curve
	P[2] = sm2_key.public_key;
	P[2].Y[0] ^= 1;
	// the point with x = 0, X = p instead of 0
	if (sm2_z256_point_from_x_bytes(&P[3], x_bytes, 0) != 1) {
		error_print();
		return -1;
	}
	sm2_z256_copy(P[3].X, sm2_z256_prime());

	for (i = 0; i < sizeof(P)/sizeof(P[0]); i++) {
		if (sm2_key_set_public_key(&pub_key, &P[i]) != -1) {
			fprintf(stderr, "invalid point %zu\n", i);
			error_print();
			return -1;
		}
	}

	if (sm2_key_set_public_key(&pub_key, &sm2_key.public_key) != 1
		|| sm2_public_key_equ(&pub_key, &sm2_key) != 1) {
		error_print();
		return -1;
	}

	printf("%s() ok\n", __FUNCTION__);
	return 1;
}

int main(void)
{
	if (test_sm2_private_key_from_der_invalid() != 1) goto err;
	if (test_sm2_private_key() != 1) goto err;
	if (test_sm2_private_key_info() != 1) goto err;
	if (test_sm2_enced_private_key_info() != 1) goto err;
	if (test_sm2_invalid_public_key() != 1) goto err;
	if (test_sm2_key_set_public_key() != 1) goto err;
	printf("%s all tests passed\n", __FILE__);
	return 0;
err:
	error_print();
	return -1;
}
