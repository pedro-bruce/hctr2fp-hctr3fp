#include "polyval.h"
#include <string.h>

/* P(x) = x^{128} + x^{127} + x^{126} + x^{121} + 1
 * lower part (bits 0..127): bits 0, 121, 126, 127. x^{128} is the bit 0 of the upper part (bits 128..255)
*/
#define P_L0 ((u128)1 | ((u128)1 << 121) | ((u128)1 << 126) | ((u128)1 << 127))

u128 polyval_dot(u128 a, u128 b)
{
    /* 1) product without reduction (carry-less): c = a * b, up to 255 bit polynomial, stored in (hi, lo). */
    u128 lo = 0, hi = 0;
    for (int i = 0; i < 128; i++)
    {
        u128 mask = -(u128)((b >> i) & 1); /* all 1 if b's bit i is 1 */
        lo ^= (a << i) & mask;
        if (i) hi ^= (a >> (128 - i)) & mask; /* shift right by 128-i, so that the bit 0 of a goes to bit i of hi */
    }

    /* 2) multiply by x^{-128} modulo P (Montgomery reduction):
     *  128 times: if the constant term is 1, add P (which resets it to 0, because P(0) = 1), then divide by x (shift right).
    */
    for (int i = 0; i < 128; i++)
    {
        u128 mask = -(lo & 1); /* all 1 if the constant term is 1 */
        lo ^= P_L0 & mask;
        hi ^= mask & 1;
        lo = (lo >> 1) | (hi << 127);
        hi >>= 1;
    }

    return lo; /* here, hi == 0, final degree is < 128 */
}

void polyval_init(polyval_t *p, const uint8_t H[16])
{
    p->H = u128_from_le16(H);
    p->S = 0;
}

void polyval_update_portable(polyval_t *p, const uint8_t *blocks, size_t nblocks)
{
    for (size_t i = 0; i < nblocks; i++)
        p->S = polyval_dot(p->S ^ u128_from_le16(blocks + 16 * i), p->H);
}

static int force_portable = 0;
void polyval_force_portable(int on) { force_portable = on; }
 
void polyval_update(polyval_t *p, const uint8_t *blocks, size_t nblocks)
{
    if (!force_portable && polyval_have_clmul()) polyval_update_clmul(p, blocks, nblocks);
    else                      polyval_update_portable(p, blocks, nblocks);
}
void polyval_update_zeropad(polyval_t *p, const uint8_t *data, size_t len)
{
    size_t nblocks = len / 16;
    size_t tail = len % 16;

    polyval_update(p, data, nblocks);

    if (tail)
    {
        uint8_t last_block[16] = {0};
        memcpy(last_block, data + 16 * nblocks, tail);
        polyval_update(p, last_block, 1);
    }
}

void polyval_final(polyval_t *p, uint8_t out[16])
{
    u128_to_le16(p->S, out);
}

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
 
int polyval_have_clmul(void)
{
    static int cached = -1;
    if (cached < 0) {
        __builtin_cpu_init();
        cached = __builtin_cpu_supports("pclmul") ? 1 : 0;
    }
    return cached;
}
 
__attribute__((target("pclmul,sse2")))
static inline __m128i dot_m128(__m128i a, __m128i b)
{
    /* 1) product of 256 bits */
    __m128i t0  = _mm_clmulepi64_si128(a, b, 0x00);                 /* a0*b0 */
    __m128i t1  = _mm_clmulepi64_si128(a, b, 0x11);                 /* a1*b1 */
    __m128i mid = _mm_xor_si128(_mm_clmulepi64_si128(a, b, 0x01),   /* a1*b0 */
                                _mm_clmulepi64_si128(a, b, 0x10));  /* a0*b1 */
    __m128i L = _mm_xor_si128(t0, _mm_slli_si128(mid, 8));
    __m128i H = _mm_xor_si128(t1, _mm_srli_si128(mid, 8));
 
    /* 2) m = L ^ (L<<121) ^ (L<<126) ^ (L<<127), truncated in 128 bits.
     *    since 121,126,127 >= 64, only the low qword of L contributes, shifting to the high qword. */
    __m128i sh = _mm_xor_si128(_mm_xor_si128(_mm_slli_epi64(L, 57), _mm_slli_epi64(L, 62)), _mm_slli_epi64(L, 63));
    __m128i m = _mm_xor_si128(L, _mm_slli_si128(sh, 8));
 
    /* 3) (m>>7) ^ (m>>2) ^ (m>>1), shifts of 128 bits */
    __m128i mh = _mm_srli_si128(m, 8);                               /* qword high -> low */
    __m128i r1 = _mm_xor_si128(_mm_xor_si128(_mm_srli_epi64(m, 7), _mm_srli_epi64(m, 2)), _mm_srli_epi64(m, 1));
    __m128i r2 = _mm_xor_si128(_mm_xor_si128(_mm_slli_epi64(mh, 57), _mm_slli_epi64(mh, 62)), _mm_slli_epi64(mh, 63));
    return _mm_xor_si128(_mm_xor_si128(H, m), _mm_xor_si128(r1, r2));
}
 
__attribute__((target("pclmul,sse2")))
u128 polyval_dot_clmul(u128 a, u128 b)
{
    __m128i r = dot_m128(_mm_loadu_si128((const __m128i *)&a), _mm_loadu_si128((const __m128i *)&b));
    u128 out;
    _mm_storeu_si128((__m128i *)&out, r);
    return out;
}
 
__attribute__((target("pclmul,sse2")))
void polyval_update_clmul(polyval_t *p, const uint8_t *blocks, size_t nblocks)
{
    __m128i S = _mm_loadu_si128((const __m128i *)&p->S);
    __m128i H = _mm_loadu_si128((const __m128i *)&p->H);
    for (size_t i = 0; i < nblocks; i++) {
        __m128i X = _mm_loadu_si128((const __m128i *)(blocks + 16 * i));
        S = dot_m128(_mm_xor_si128(S, X), H);
    }
    _mm_storeu_si128((__m128i *)&p->S, S);
}
 
#else  /* no-x86: without accelerated version */
 
int  polyval_have_clmul(void) { return 0; }
u128 polyval_dot_clmul(u128 a, u128 b) { return polyval_dot(a, b); }
void polyval_update_clmul(polyval_t *p, const uint8_t *blocks, size_t n)
{ polyval_update_portable(p, blocks, n); }
 
#endif