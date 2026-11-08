#ifndef POLYVAL_H
#define POLYVAL_H

#include <stddef.h>
#include <stdint.h>
#include "base_r.h"


/* POLYVAL of RFC 8452 (without special instructions).
 * RFC convention: a block of 16 bytes is interpreted as a little-endian 128-bit integer,
 * and the bit i of the integer is the coeficient of x^i in the polynomial.
 * GF(2^{128}) is defined by the irreducible polynomial x^{128} + x^{127} + x^{126} + x^{121} + 1.
 * 
 * dot(a, b) = a * b * x^{128} (multiplication in GF(2^{128}))
 * S_0 = 0; S_j = dot(S_{j-1} XOR X_j, H); output = S_m
*/

typedef struct {
    u128 H; /* key hash (16 bytes -> integer) */
    u128 S; /* state */
} polyval_t;

/* dot(a, b) of RFC 8452, directly on integers */
u128 polyval_dot(u128 a, u128 b);

/* returns 1 if CPU has PCLMULQDQ support */
int polyval_have_clmul(void);

/* only calls if polyval_have_clmul() returns 1 */
u128 polyval_dot_clmul(u128 a, u128 b);

void polyval_init(polyval_t *p, const uint8_t H[16]);

/* absorbs nblocks complete blocks of 16 bytes */
void polyval_update(polyval_t *p, const uint8_t *blocks, size_t nblocks);
void polyval_update_clmul(polyval_t *p, const uint8_t *blocks, size_t nblocks);
void polyval_update_portable(polyval_t *p, const uint8_t *blocks, size_t nblocks);

void polyval_force_portable(int on);

/* absorbs len bytes, if len is not a multiple of 16, the last block is zero-padded to 16 bytes (is the padding used for tweak: pad(T)).
 * padding "1||0*" of tail must be done by the caller
*/
void polyval_update_zeropad(polyval_t *p, const uint8_t *data, size_t len);

void polyval_final(polyval_t *p, uint8_t out[16]);

#endif