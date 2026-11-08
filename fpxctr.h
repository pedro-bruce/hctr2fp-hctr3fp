#ifndef FPXCTR_H
#define FPXCTR_H

#include <stddef.h>
#include <stdint.h>
#include "aes.h"

typedef enum {
    FP_ENCRYPT = 0,
    FP_DECRYPT = 1
} fp_mode_t;

/* fpXCTR (paper's algorithm 1): encrypt/decrypt the tail of a message in base r.
 *
 *   aes : AES context with key K used for the keystream
 *   seed: S (16 bytes), derived in HCTR2-FP as S = MM xor UU xor L
 *   src : m digits, one per byte, each in [0, r)
 *   dst : m digits of output (can be the same buffer as src)
 *   r   : radix in [2, 256]
 *
 * Keystream: block_i = AES_K( (LE64(counter) || 0^64) xor S ), counter = 1, 2, 3, ...
 *   - r power of two (r = 2^b): each block yields floor(128/b) digits,
 *     digit j = (ks >> (j*b)) & (r-1), where ks is the block read as a little-endian integer.
 *     The counter advances once per block.
 *   - other r: one block per digit, digit = ks mod r. The counter advances per digit.
 * Encrypt: dst = (src + ks_digit) mod r
 * Decrypt: dst = (src - ks_digit) mod r
 *
 * Returns 1 on success; 0 if r is outside [2,256], any digit of src >= r, or
 * AES failure. In case of failure, dst should not be used. */
int fpxctr(const aes_ctx_t *aes, const uint8_t seed[16], const uint8_t *src, uint8_t *dst, size_t m, unsigned r, fp_mode_t mode);

#endif