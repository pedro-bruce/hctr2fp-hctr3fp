#include "base_r.h"

size_t base_r_k0 (unsigned r)
{
    if (r < 2 || r > 256) return 0;

    size_t k = 0;
    u128 p = 1;

    for (;;) {
        /* r^(k+1) >= 2^128  <=>  p * r > U128_MAX  <=>  p > U128_MAX / r */
        if (p > U128_MAX / r) return k + 1;
        p *= r;
        k++;
    }
}

int base_r_dec(const uint8_t *digits, size_t k, unsigned r, u128 *out)
{
    u128 v = 0;

    /* Horner's method */
    for (size_t i = k; i-- > 0; ) {
        if (digits[i] >= r) return 0;
        
        /* v*r + digits[i] <= U128_MAX  <=>  v <= (U128_MAX - digits[i]) / r */
        if (v > (U128_MAX - digits[i]) / r) return 0;
        
        v = v * r + digits[i];
    }

    *out = v;
    return 1;
}

int base_r_enc(u128 v, size_t k, unsigned r, uint8_t *digits)
{
    for (size_t i = 0; i < k; i++) {
        digits[i] = (uint8_t)(v % r);
        v /= r;
    }

    return v == 0;
}

void u128_to_le16(u128 v, uint8_t out[16])
{
    for (int i = 0; i < 16; i++)
        out[i] = (uint8_t)(v >> (8 * i));
}

u128 u128_from_le16(const uint8_t in[16])
{
    u128 v = 0;

    for (int i = 15; i >= 0; i--)
        v = (v << 8) | in[i];

    return v;
}
