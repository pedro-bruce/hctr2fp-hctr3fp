#include "base_r.h"
#include <stdio.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, ...) do { if (cond) printf("ok   "); else { printf("FAIL "); fails++; } \
                              printf(__VA_ARGS__); printf("\n"); } while (0)

static uint64_t rng_state = 0x9E3779B97F4A7C15ULL;

static uint64_t rng(void)                 /* xorshift64: deterministic */
{
    rng_state ^= rng_state << 13; rng_state ^= rng_state >> 7; rng_state ^= rng_state << 17;
    return rng_state;
}

static u128 rand128(void) { return ((u128)rng() << 64) | rng(); }

int main(void)
{
    /* 1. Text example: [3,4,1] in base 10 <-> 143 */
    uint8_t d[3] = {3, 4, 1}, back[3];
    u128 v;
    CHECK(base_r_dec(d, 3, 10, &v) && v == 143, "dec [3,4,1] base 10 = 143");
    CHECK(base_r_enc(143, 3, 10, back) && !memcmp(d, back, 3), "enc 143 -> [3,4,1]");

    /* 2. k0 against paper's table 1 */
    struct { unsigned r; size_t k0; } tab[] = {
        {2,128},
        {4,64},
        {8,43},
        {10,39},
        {16,32},
        {26,28},
        {32,26},
        {36,25},
        {58,22},
        {62,22},
        {63,22},
        {64,22},
        {66,22},
        {85,20},
        {256,16}
    };

    for (size_t i = 0; i < sizeof tab / sizeof *tab; i++)
        CHECK(base_r_k0(tab[i].r) == tab[i].k0, "k0(%u) = %zu (obtained %zu)",
              tab[i].r, tab[i].k0, base_r_k0(tab[i].r));

    /* 3. Round-trip: all radix 2..256, random values + extremes */
    int rt_ok = 1;

    for (unsigned r = 2; r <= 256; r++) {
        size_t k0 = base_r_k0(r);

        uint8_t dig[128];

        u128 tests[6] = { 0, 1, U128_MAX, U128_MAX - 1, rand128(), rand128() };

        for (int t = 0; t < 6; t++) {
            u128 w;

            if (!base_r_enc(tests[t], k0, r, dig) || !base_r_dec(dig, k0, r, &w) || w != tests[t]) rt_ok = 0;
        }
    }
    CHECK(rt_ok, "round-trip enc/dec for r = 2..256");

    /* 4. Domain: r = 10, k0 = 39. 2^128 - 1 is valid; 2^128 not. */
    uint8_t dig[39];

    base_r_enc(U128_MAX, 39, 10, dig);

    CHECK(base_r_dec(dig, 39, 10, &v) && v == U128_MAX, "2^128-1 decodifica em base 10");

    /* 2^128-1 = ...211455 -> dig[0] = 5; switch for 6 is exactly 2^128 */
    dig[0] = 6;
    CHECK(!base_r_dec(dig, 39, 10, &v), "2^128 is rejected (out of domain)");
    memset(dig, 9, 39);
    CHECK(!base_r_dec(dig, 39, 10, &v), "39 nines is rejected");

    /* 5. Invalid digit (>= r) */
    uint8_t bad[2] = {3, 10};
    CHECK(!base_r_dec(bad, 2, 10, &v), "digit 10 in base 10 is rejected");

    /* 6. Powers of two: the domain is only "full" when b = log2(r) divides 128.
     *    r = 2, 4, 16, 256 -> r^k0 = 2^128 (every sequence of k0 digits is valid)
     *    r = 8, 32, 64, 128 -> r^k0 > 2^128 (there are rejected sequences) */
    unsigned full[] = {2, 4, 16, 256}, partial[] = {8, 32, 64, 128};

    for (size_t i = 0; i < 4; i++) {
        uint8_t mx[128];
        size_t k0 = base_r_k0(full[i]);

        memset(mx, full[i] - 1, k0);
        CHECK(base_r_dec(mx, k0, full[i], &v) && v == U128_MAX, "r=%u: k0 max digits decodes in 2^128-1 (full domain)", full[i]);
    }
    for (size_t i = 0; i < 4; i++) {
        uint8_t mx[128];
        size_t k0 = base_r_k0(partial[i]);
        
        memset(mx, partial[i] - 1, k0);
        CHECK(!base_r_dec(mx, k0, partial[i], &v), "r=%u (k0=%zu): k0 max digits are rejected (restricted domain)", partial[i], k0);
    }

    /* 7. u128 <-> 16 bytes little-endian */
    u128 x = rand128(); uint8_t b16[16];
    u128_to_le16(x, b16);
    CHECK(u128_from_le16(b16) == x, "u128 <-> 16 bytes LE");
    u128_to_le16(1, b16);
    CHECK(b16[0] == 1 && b16[15] == 0, "1 -> byte[0] = 1 (little-endian)");

    printf(fails ? "\n%d FAILS\n" : "\nall tests passed\n", fails);
    return fails != 0;
}