#ifndef HCTR3FP_H
#define HCTR3FP_H

#include <stddef.h>
#include <stdint.h>
#include "aes.h"
#include "polyval.h"

typedef struct {
    aes_ctx_t aes_k;    // master key
    aes_ctx_t aes_e;    // derived key 
    polyval_t poly;     // polyval with key Kh = E_e(0^{128})
    uint8_t L[16];      // L = E_e(0^{15} || 0x01) (byte[15] = 1)
    unsigned r;         // radix
    size_t k0;          // minimum message length in digits
} hctr3fp_t;

typedef enum {
    HCTR3FP_OK = 0,
    HCTR3FP_ERR_PARAM,          // radix out of bounds, invalid key length, null pointer
    HCTR3FP_ERR_TOO_SHORT,      // message length < k0
    HCTR3FP_ERR_DIGIT,          // message contains a digit >= r
    HCTR3FP_ERR_OVERFLOW,       // first block of the message is too large to fit in 128 bits
    HCTR3FP_ERR_AES,            // AES operation failed (OpenSSL)
    HCTR3FP_ERR_HASH            // SHA-256 failed (OpenSSL)
} hctr3fp_status;

const char *hctr3fp_strerror(hctr3fp_status s);

/* key_len = 16 (AES-128) or 32 (AES-256). */
hctr3fp_status hctr3fp_init(hctr3fp_t *h, const uint8_t *key, size_t key_len, unsigned r);

void hctr3fp_free(hctr3fp_t *h);

hctr3fp_status hctr3fp_encrypt(const hctr3fp_t *h, uint8_t *dst, const uint8_t *src, size_t len, const uint8_t *tweak, size_t tweak_len);

hctr3fp_status hctr3fp_decrypt(const hctr3fp_t *h, uint8_t *dst, const uint8_t *src, size_t len, const uint8_t *tweak, size_t tweak_len);

#endif