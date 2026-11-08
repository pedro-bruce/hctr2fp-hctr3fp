#ifndef HCTR2FP_H
#define HCTR2FP_H

#include <stddef.h>
#include <stdint.h>
#include "aes.h"
#include "polyval.h"

/* HCTR2-FP: HCTR2 adapted for digits in base r (2 <= r <= 256).
 * 
 * messages are vectors of digits, one digit per byte, each one in [0, r).
 * message length is preserved and must be >= k0 = ceil(128 / log2(r)).
 * deterministic cypher and without authentication: never reusee the same key and tweak */

typedef struct {
    aes_ctx_t aes;      // AES context for E_K and E_K^{-1}
    polyval_t polyval;  // POLYVAL context with key H = E_K(0^128) and state S = 0
    uint8_t L[16];      // L = E_K(0^127 || 1) (block with byte[0] = 1, little-endian convention)
    unsigned r;         // radix
    size_t k0;          // minimum message length in digits
} hctr2fp_t;

typedef enum {
    HCTR2FP_OK = 0,
    HCTR2FP_ERR_PARAM,          // radix out of bounds, invalid key length, null pointer
    HCTR2FP_ERR_TOO_SHORT,      // message length < k0
    HCTR2FP_ERR_DIGIT,          // message contains a digit >= r
    HCTR2FP_ERR_OVERFLOW,       // first block of the message is too large to fit in 128 bits
    HCTR2FP_ERR_AES             // AES operation failed (OpenSSL)
} hctr2fp_status;

const char *hctr2fp_strerror(hctr2fp_status status);

hctr2fp_status hctr2fp_init(hctr2fp_t *h, const uint8_t *key, size_t key_len, unsigned r);
void hctr2fp_free(hctr2fp_t *h);

hctr2fp_status hctr2fp_encrypt(const hctr2fp_t *h, uint8_t *dst, const uint8_t *src, size_t len, const uint8_t *tweak, size_t tweak_len);
hctr2fp_status hctr2fp_decrypt(const hctr2fp_t *h, uint8_t *dst, const uint8_t *src, size_t len, const uint8_t *tweak, size_t tweak_len);

#endif