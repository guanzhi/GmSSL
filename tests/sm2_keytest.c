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

static const uint8_t oid_test_ec_public_key[] = {
	0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 };
// 1.2.156.10197.1.301
static const uint8_t oid_test_sm2_curve[] = {
	0x06, 0x08, 0x2a, 0x81, 0x1c, 0xcf, 0x55, 0x01, 0x82, 0x2d };
// 1.2.156.10197.1.301 with the subidentifier 1 encoded as 80 01
static const uint8_t oid_test_sm2_curve_non_minimal[] = {
	0x06, 0x09, 0x2a, 0x81, 0x1c, 0xcf, 0x55, 0x80, 0x01, 0x82, 0x2d };

// SubjectPublicKeyInfo with the given curve OID and uncompressed point
static size_t oid_test_spki(uint8_t *buf, const uint8_t *curve_oid, size_t curve_oid_len,
	const uint8_t point[65])
{
	size_t algor_len = sizeof(oid_test_ec_public_key) + curve_oid_len;
	size_t i = 0;

	buf[i++] = 0x30;
	buf[i++] = (uint8_t)(2 + algor_len + 2 + 66);
	buf[i++] = 0x30;
	buf[i++] = (uint8_t)algor_len;
	memcpy(buf + i, oid_test_ec_public_key, sizeof(oid_test_ec_public_key));
	i += sizeof(oid_test_ec_public_key);
	memcpy(buf + i, curve_oid, curve_oid_len);
	i += curve_oid_len;
	buf[i++] = 0x03;
	buf[i++] = 66;
	buf[i++] = 0x00;
	memcpy(buf + i, point, 65);
	return i + 65;
}

// ECPrivateKey with private key 1 and the given parameters, without the public key
static size_t sm2_test_ec_private_key(uint8_t *buf, const uint8_t *curve_oid, size_t curve_oid_len)
{
	size_t i = 0;

	buf[i++] = 0x30;
	buf[i++] = (uint8_t)(3 + 34 + 2 + curve_oid_len);
	buf[i++] = 0x02;
	buf[i++] = 1;
	buf[i++] = 1;
	buf[i++] = 0x04;
	buf[i++] = 32;
	memset(buf + i, 0, 31);
	buf[i + 31] = 1;
	i += 32;
	buf[i++] = 0xa0;
	buf[i++] = (uint8_t)curve_oid_len;
	memcpy(buf + i, curve_oid, curve_oid_len);
	return i + curve_oid_len;
}

// The curve OID in SubjectPublicKeyInfo and in the ECPrivateKey parameters must use the
// fewest possible octets for each subidentifier
static int test_sm2_key_curve_oid_non_minimal(void)
{
	SM2_Z256_POINT G;
	uint8_t point[65];
	uint8_t buf[128];
	const uint8_t *cp;
	size_t len;
	SM2_KEY sm2_key;

	sm2_z256_point_mul_generator(&G, sm2_z256_one());
	sm2_z256_point_to_uncompressed_octets(&G, point);

	len = oid_test_spki(buf, oid_test_sm2_curve_non_minimal, sizeof(oid_test_sm2_curve_non_minimal),
		point);
	cp = buf;
	if (sm2_public_key_info_from_der(&sm2_key, &cp, &len) != -1) {
		error_print();
		return -1;
	}
	len = oid_test_spki(buf, oid_test_sm2_curve, sizeof(oid_test_sm2_curve), point);
	cp = buf;
	if (sm2_public_key_info_from_der(&sm2_key, &cp, &len) != 1
		|| asn1_length_is_zero(len) != 1
		|| sm2_z256_point_equ(&sm2_key.public_key, &G) != 1) {
		error_print();
		return -1;
	}

	len = sm2_test_ec_private_key(buf, oid_test_sm2_curve_non_minimal,
		sizeof(oid_test_sm2_curve_non_minimal));
	cp = buf;
	if (sm2_private_key_from_der(&sm2_key, &cp, &len) != -1) {
		error_print();
		return -1;
	}
	len = sm2_test_ec_private_key(buf, oid_test_sm2_curve, sizeof(oid_test_sm2_curve));
	cp = buf;
	if (sm2_private_key_from_der(&sm2_key, &cp, &len) != 1
		|| asn1_length_is_zero(len) != 1
		|| sm2_z256_point_equ(&sm2_key.public_key, &G) != 1) {
		error_print();
		return -1;
	}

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
	if (test_sm2_private_key() != 1) goto err;
	if (test_sm2_key_curve_oid_non_minimal() != 1) goto err;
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
