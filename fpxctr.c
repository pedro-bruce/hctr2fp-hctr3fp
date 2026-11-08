#include "fpxctr.h"
#include "base_r.h"
#include <string.h>

#define BATCH 64 /* AES blocks per EVP call */

static void make_block(uint8_t block[16], uint64_t counter, const uint8_t seed[16])
{
    for (int i = 0; i < 8; i++) block[i] = (uint8_t)(counter >> (i * 8)); /* LE64(counter) */
    memset(block + 8, 0, 8); /* || 0^{64} */
    for (int i = 0; i < 16; i++) block[i] ^= seed[i]; /* xor s */
}

int fpxctr(const aes_ctx_t *aes, const uint8_t seed[16], const uint8_t *src, uint8_t *dst, size_t m, unsigned r, fp_mode_t mode)
{
    if (r < 2 || r > 256) return 0; /* invalid radix */
    for (size_t i = 0; i < m; i++) if (src[i] >= r) return 0; /* invalid digit */

    const int pow2 = (r & (r - 1)) == 0; /* r is a power of two */
    const unsigned b = pow2 ? (unsigned)__builtin_ctz(r) : 0; /* bits per digit */
    const size_t dpb = pow2 ? (128 / b) : 1; /* digits per block */

    uint8_t ks[BATCH * 16];
    uint64_t counter = 1;
    size_t i = 0;

    while (i<m) {
        size_t remaining = m - i;
        size_t nblocks = (remaining + dpb - 1) / dpb;
        if (nblocks > BATCH) nblocks = BATCH;

        for (size_t j = 0; j < nblocks; j++)
            make_block(ks + 16 * j, counter + j, seed);

        counter += nblocks;

        if (!aes_encrypt_blocks(aes, ks, ks, nblocks)) return 0;

        for (size_t j = 0; j < nblocks; j++) {
            u128 w = u128_from_le16(ks + 16 * j);
            size_t cnt = dpb < (m-i) ? dpb : (m-i);

            for (size_t k = 0; k < cnt; k++) {
                unsigned kd, d = src[i+k];
                if (pow2)
                {
                    kd = (unsigned)(w & (r-1));
                    w >>= b;
                }
                else
                    kd = (unsigned)(w % r);

                unsigned v = (mode == FP_ENCRYPT) ? d + kd : d + r - kd;
                dst[i+k] = (uint8_t)(pow2 ? (v & (r-1)) : (v % r));
            }
            i += cnt;
        }
    }

    return 1;
}