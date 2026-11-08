#include "fpelk.h"
#include <string.h>

#define BATCH 64

u128 fpelk_lfsr_next(u128 s)
{
    u128 mask = -(s >> 127);            // all 1 if 127th bit of s is 1, else 0
    return (s << 1) ^ (0x87 & mask);
}

int fpelk(const aes_ctx_t *aes, const uint8_t seed[16], const uint8_t *src, uint8_t *dst, size_t m, unsigned r, fp_mode_t dir)
{
    if (r < 2 || r > 256) return 0;
    for (size_t i = 0; i < m; i++) {
        if (src[i] >= r) return 0;
    }

    const int pow2 = (r & (r - 1)) == 0;                // r is a power of two
    const unsigned b = pow2 ? __builtin_ctz(r) : 0;     // log2(r) if r is a power of two
    const size_t digits_per_block = pow2 ? 128 / b : 1; // number of digits per AES block

    uint8_t ks[16 * BATCH];                             // buffer for keystream blocks
    u128 lfsr = u128_from_le16(seed);
    size_t i = 0;

    while (i < m) {
        size_t nb = (m - i + digits_per_block - 1) / digits_per_block;
        if (nb > BATCH) nb = BATCH;

        for (size_t k = 0; k < nb; k++) {
            u128_to_le16(lfsr, ks + 16 * k);
            lfsr = fpelk_lfsr_next(lfsr);
        }

        if (!aes_encrypt_blocks(aes, ks, ks, nb)) return 0;

        for (size_t k = 0; k < nb; k++) {
            u128 w = u128_from_le16(ks + 16 * k);
            size_t cnt = digits_per_block < (m - i) ? digits_per_block : (m - i);
            for (size_t j = 0; j < cnt; j++) {
                unsigned kd, d = src[i + j];

                if (pow2)
                {
                    kd = (unsigned)(w & (r - 1));
                    w >>= b;
                }
                else
                {
                    kd = (unsigned)(w % r);
                }

                unsigned v = (dir == FP_ENCRYPT) ? d + kd : d + r - kd;
                dst[i + j] = (uint8_t)(pow2 ? (v & (r - 1)) : (v % r));
            }
            
            i += cnt;
        }
    }

    return 1;
}