/*
 *  Copyright 2014-2026 The GmSSL Project. All Rights Reserved.
 *
 *  Licensed under the Apache License, Version 2.0 (the License); you may
 *  not use this file except in compliance with the License.
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 */

#ifndef GMSSL_ML_DSA_H
#define GMSSL_ML_DSA_H


#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>


#ifdef __cplusplus
extern "C" {
#endif


#define ML_DSA_Q 8380417 // = 2^23 - 2^13 + 1
#define ML_DSA_ZETA 1753 // 512 root of unity in Z_q
#define ML_DSA_N 256


#define ML_DSA_44_K	4
#define ML_DSA_44_L	4
#define ML_DSA_65_K	6
#define ML_DSA_65_L	5
#define ML_DSA_87_K	8
#define ML_DSA_87_L	7


typedef int32_t ml_dsa_poly_t[256];


#define ML_DSA_FMT_POLY	1
#define ML_DSA_FMT_HEX	2

int  ml_dsa_poly_print(FILE *fp, int fmt, int ind, const char *label, const ml_dsa_poly_t a);
void ml_dsa_poly_set_zero(ml_dsa_poly_t r);
int  ml_dsa_poly_rand(ml_dsa_poly_t r);
int  ml_dsa_poly_uniform_sample(ml_dsa_poly_t r, const uint8_t rho[32], uint8_t j, uint8_t i);
int  ml_dsa_poly_uniform_sample_sm3(ml_dsa_poly_t r, const uint8_t rho[32], uint8_t j, uint8_t i);
int  ml_dsa_poly_cbd_sample(ml_dsa_poly_t r, int eta, const uint8_t secret[32], uint8_t n);
int  ml_dsa_poly_equ(const ml_dsa_poly_t a, const ml_dsa_poly_t b);
void ml_dsa_poly_add(ml_dsa_poly_t r, const ml_dsa_poly_t a, const ml_dsa_poly_t b);
void ml_dsa_poly_sub(ml_dsa_poly_t r, const ml_dsa_poly_t a, const ml_dsa_poly_t b);

extern const ml_dsa_poly_t zetas;

int  ml_dsa_poly_ntt(ml_dsa_poly_t a);
int  ml_dsa_poly_inv_ntt(ml_dsa_poly_t a);
int  ml_dsa_poly_ntt_mul(ml_dsa_poly_t r, const ml_dsa_poly_t a, const ml_dsa_poly_t b);
void ml_dsa_poly_copy(ml_dsa_poly_t r, const ml_dsa_poly_t a);
int  ml_dsa_poly_mul(ml_dsa_poly_t r, const ml_dsa_poly_t a, const ml_dsa_poly_t b);
void ml_dsa_poly_ntt_mul_scalar(ml_dsa_poly_t r, int scalar, const ml_dsa_poly_t a);


typedef struct {
	ml_dsa_poly_t t1[ML_DSA_44_K];
} ML_DSA_44_PUBLIC_KEY;

typedef struct {
	uint8_t rho[32];
	ml_dsa_poly_t t1[ML_DSA_44_K];
	ml_dsa_poly_t t0[ML_DSA_44_K];
	uint8_t tr[64];
	uint8_t K[32];
	ml_dsa_poly_t s1[ML_DSA_44_L];
	ml_dsa_poly_t s2[ML_DSA_44_K];
} ML_DSA_44_KEY;

typedef struct {
	uint8_t rho[32];
	ml_dsa_poly_t t1[ML_DSA_65_K];
	ml_dsa_poly_t t0[ML_DSA_65_K];
	uint8_t tr[64];
	uint8_t K[32];
	ml_dsa_poly_t s1[ML_DSA_65_L];
	ml_dsa_poly_t s2[ML_DSA_65_K];
} ML_DSA_65_KEY;

typedef struct {
	uint8_t rho[32];
	ml_dsa_poly_t t1[ML_DSA_87_K];
	ml_dsa_poly_t t0[ML_DSA_87_K];
	uint8_t tr[64];
	uint8_t K[32];
	ml_dsa_poly_t s1[ML_DSA_87_L];
	ml_dsa_poly_t s2[ML_DSA_87_K];
} ML_DSA_87_KEY;

typedef struct {
	int oid;
	uint8_t seed[32];
	union {
		ML_DSA_44_PRIVATE_KEY ml_dsa_44;
		ML_DSA_65_PRIVATE_KEY ml_dsa_65;
		ML_DSA_87_PRIVATE_KEY ml_dsa_87;
	} u;
} ML_DSA_KEY;

#define ML_DSA_44_PUBLIC_KEY_SIZE 1312
#define ML_DSA_65_PUBLIC_KEY_SIZE 1952
#define ML_DSA_87_PUBLIC_KEY_SIZE 2592

#define ML_DSA_44_PRIVATE_KEY_SIZE 2560
#define ML_DSA_65_PRIVATE_KEY_SIZE 4032
#define ML_DSA_87_PRIVATE_KEY_SIZE 4896

int ml_dsa_key_generate(ML_DSA_KEY *key);
int ml_dsa_key_generate_ex(ML_DSA_KEY *key, const uint8_t seed[32]);
int ml_dsa_public_key_to_bytes(const ML_DSA_KEY *key, uint8_t **out, size_t *outlen);
int ml_dsa_public_key_from_bytes_ex(ML_DSA_KEY *key, int oid, const uint8_t **in, size_t *inlen);
int ml_dsa_public_key_print(FILE *fp, int fmt, int ind, const char *label, const ML_DSA_KEY *key);
int ml_dsa_private_key_to_bytes(const ML_DSA_KEY *key, uint8_t **out, size_t *outlen);
int ml_dsa_private_key_from_bytes_ex(ML_DSA_KEY *key, int oid, const uint8_t **in, size_t *inlen);
int ml_dsa_private_key_print(FILE *fp, int fmt, int ind, const char *label, const ML_DSA_KEY *key);


typedef struct {
	uint8_t c[32];
	ml_dsa_poly_t z[ML_DSA_44_L];
	uint8_t h[ML_DSA_44_W + ML_DSA_44_K]; // 80 + 4 = 84
} ML_DSA_44_SIGNATURE;

typedef struct {
	uint8_t c[48];
	ml_dsa_poly_t z[ML_DSA_65_L];
	uint8_t h[ML_DSA_65_W + ML_DSA_65_K]; // 55 + 6 = 61
} ML_DSA_65_SIGNATURE;

typedef struct {
	uint8_t c[64];
	ml_dsa_poly_t z[ML_DSA_87_L];
	uint8_t h[ML_DSA_87_W + ML_DSA_87_K]; // 75 + 8 = 83
} ML_DSA_87_SIGNATURE;

typedef struct {
	int oid;
	union {
		ML_DSA_44_SIGNATURE ml_dsa_44;
		ML_DSA_65_SIGNATURE ml_dsa_65;
		ML_DSA_87_SIGNATURE ml_dsa_87;
	} u;
} ML_DSA_SIGNATURE;

#define ML_DSA_44_SIGNATURE_SIZE 2420
#define ML_DSA_65_SIGNATURE_SIZE 3309
#define ML_DSA_87_SIGNATURE_SIZE 4627

int ml_dsa_signature_size(int oid, size_t *siglen);
int ml_dsa_signature_to_bytes(const ML_DSA_SIGNATURE *sig, uint8_t **out, size_t *outlen);
int ml_dsa_signature_from_bytes_ex(ML_DSA_SIGNATURE *sig, int oid, const uint8_t **in, size_t *inlen);
int ml_dsa_signature_print_ex(FILE *fp, int fmt, int ind, const char *label, const ML_DSA_SIGNATURE *sig);


typedef struct {
	SHAKE_CTX shake_ctx;
	ML_DSA_KEY key;
} ML_DSA_SIGN_CTX;

int ml_dsa_sign_init(ML_DSA_SIGN_CTX *ctx, const ML_DSA_KEY *key, const uint8_t *ctx_str, size_t ctx_str_len);
int ml_dsa_sign_init_ex(ML_DSA_SIGN_CTX *ctx, const ML_DSA_KEY *key, const uint8_t *ctx_str, size_t ctx_str_len, const uint8_t rnd[32]);
int ml_dsa_sign_update(ML_DSA_SIGN_CTX *ctx, const uint8_t *data, size_t datalen);
int ml_dsa_sign_finish(ML_DSA_SIGN_CTX *ctx, uint8_t *sig, size_t *siglen);
int ml_dsa_sign_finish_ex(ML_DSA_SIGN_CTX *ctx, ML_DSA_SIGNATURE *sig);

int ml_dsa_verify_init(ML_DSA_SIGN_CTX *ctx, const ML_DSA_KEY *key, const uint8_t *ctx_str, size_t ctx_str_len);
int ml_dsa_verify_update(ML_DSA_SIGN_CTX *ctx, const uint8_t *data, size_t datalen);
int ml_dsa_verify_finish(ML_DSA_SIGN_CTX *ctx, const uint8_t *sig, size_t siglen);
int ml_dsa_verify_finish_ex(ML_DSA_SIGN_CTX *ctx, const ML_DSA_SIGNATURE *sig);


#ifdef __cplusplus
}
#endif
#endif
