#ifndef FPELK_H
#define FPELK_H

#include <stddef.h>
#include <stdint.h>
#include "aes.h"
#include "base_r.h"
#include "fpxctr.h"

/* 128 bit LFSR for the FPELK tweak generation (paper's 3rd algorithm).
 * state is a little-endian integer; next state is s' = (s << 1) ^ (0x87 if 127th bit of s is 1).
 * the polynomial is x^128 + x^7 + x^2 + x + 1 */
u128 fpelk_lfsr_next(u128 s);

/* fpELK (paper's algorithm 2): similar to fpXCTR, but AES input is the LFSR state.
 * lfsr = S; for each block: ks = AES_K'(lfsr), lfsr = next(lfsr).
 * digit extraction is the same as fpXCTR.
 * AES must contains derived key K'e. 
 * returns 1 on success; 0 if r is outside [2,256], any digit of src >= r, or failure in AES.
 */
int fpelk(const aes_ctx_t *aes, const uint8_t seed[16], const uint8_t *src, uint8_t *dst, size_t m, unsigned r, fp_mode_t dir);

#endif