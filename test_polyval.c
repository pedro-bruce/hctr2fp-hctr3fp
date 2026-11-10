#include "polyval.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int fails = 0;
#define CHECK(cond, ...) do { if (cond) printf("ok   "); else { printf("FAIL "); fails++; } \
                              printf(__VA_ARGS__); printf("\n"); } while (0)

static void hex2bin(const char *h, uint8_t *o, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        sscanf(h + 2*i, "%2x", &v);
        o[i] = (uint8_t)v;
    }
}

static void print_hex(const char *label, const uint8_t *p, size_t n)
{
    printf("  %-9s", label);
    for (size_t i = 0; i < n; i++)
        printf("%02x", p[i]);
    printf("\n");
}

int main(void)
{
    uint8_t a[16], b[16], expect[16], got[16];

    /* RFC 8452, Appendix A: dot(a, b) */
    hex2bin("66e94bd4ef8a2c3b884cfa59ca342b2e", a, 16);
    hex2bin("ff000000000000000000000000000000", b, 16);
    hex2bin("ebe563401e7e91ea3ad6426b8140c394", expect, 16);
    u128_to_le16(polyval_dot(u128_from_le16(a), u128_from_le16(b)), got);
    CHECK(!memcmp(got, expect, 16), "RFC 8452 A: dot(a, b)");
    print_hex("got:", got, 16);
    print_hex("expected:", expect, 16);

    /* RFC 8452, Appendix A: POLYVAL(H, X_1, X_2) */
    uint8_t H[16], X[32];
    hex2bin("25629347589242761d31f826ba4b757b", H, 16);
    hex2bin("4f4f95668c83dfb6401762bb2d01a262"
            "d1a24ddd2721d006bbe45f20d3c9f362", X, 32);
    hex2bin("f7a3b47b846119fae5b7866cf5e5b77e", expect, 16);

    polyval_t p;
    polyval_init(&p, H);
    polyval_update(&p, X, 2);
    polyval_final(&p, got);
    CHECK(!memcmp(got, expect, 16), "RFC 8452 A: POLYVAL(H, X1, X2)");
    print_hex("got:", got, 16);
    print_hex("expected:", expect, 16);

    /* Incremental (one block at a time) == all at once */
    polyval_init(&p, H);
    polyval_update(&p, X, 1);
    polyval_update(&p, X + 16, 1);
    polyval_final(&p, got);
    CHECK(!memcmp(got, expect, 16), "incremental update == batch update");

    /* Zero padding: 20 bytes == 32 bytes with last 12 = 0 */
    uint8_t Y[32] = {0}, out1[16], out2[16];
    memcpy(Y, X, 20);
    polyval_init(&p, H);
    polyval_update_zeropad(&p, X, 20);
    polyval_final(&p, out1);
    polyval_init(&p, H);
    polyval_update(&p, Y, 2);
    polyval_final(&p, out2);
    CHECK(!memcmp(out1, out2, 16), "update_zeropad(20 bytes) == 2 blocks with zeros");

    /* Algebraic properties of dot: commutative and distributive over XOR */
    u128 x = u128_from_le16(X), y = u128_from_le16(X + 16), h = u128_from_le16(H);
    CHECK(polyval_dot(x, y) == polyval_dot(y, x), "dot is commutative");
    CHECK(polyval_dot(x ^ y, h) == (polyval_dot(x, h) ^ polyval_dot(y, h)), "dot is distributive over XOR");
    CHECK(polyval_dot(0, h) == 0, "dot(0, h) = 0");


    /* ---------- PCLMULQDQ ---------- */
    if (!polyval_have_clmul()) {
        printf("--   CPU without PCLMULQDQ: accelerated version tests ignored\n");
    } else {
        /* RFC vectors with the accelerated version */
        hex2bin("66e94bd4ef8a2c3b884cfa59ca342b2e", a, 16);
        hex2bin("ff000000000000000000000000000000", b, 16);
        hex2bin("ebe563401e7e91ea3ad6426b8140c394", expect, 16);
        u128_to_le16(polyval_dot_clmul(u128_from_le16(a), u128_from_le16(b)), got);
        CHECK(!memcmp(got, expect, 16), "CLMUL: RFC 8452 A: dot(a, b)");

        hex2bin("f7a3b47b846119fae5b7866cf5e5b77e", expect, 16);
        polyval_init(&p, H);
        polyval_update_clmul(&p, X, 2);
        polyval_final(&p, got);
        CHECK(!memcmp(got, expect, 16), "CLMUL: RFC 8452 A: POLYVAL(H, X1, X2)");

        /* dot: 200.000 random pairs + extremes */
        uint64_t st = 0x123456789ABCDEF1ULL;
        #define RND() (st ^= st << 13, st ^= st >> 7, st ^= st << 17, st)
        int dot_ok = 1;
        u128 ext[] = {0, 1, 2, (u128)1 << 63, (u128)1 << 64, (u128)1 << 127, U128_MAX, U128_MAX >> 1, ~(u128)0 << 64};

        for (size_t i = 0; i < sizeof ext / sizeof *ext; i++)
            for (size_t j = 0; j < sizeof ext / sizeof *ext; j++)
                if (polyval_dot(ext[i], ext[j]) != polyval_dot_clmul(ext[i], ext[j]))
                    dot_ok = 0;
        
        for (int i = 0; i < 200000; i++) {
            u128 x = ((u128)RND() << 64) | RND(), y = ((u128)RND() << 64) | RND();
            if (polyval_dot(x, y) != polyval_dot_clmul(x, y))
                dot_ok = 0;
        }
        CHECK(dot_ok, "CLMUL == portable in dot(): extremes + 200.000 random pairs");

        /* update: buffers of 0..100 blocks, with keys and random initial states */
        int upd_ok = 1;
        for (int n = 0; n <= 100; n++) {
            uint8_t key[16], buf[100 * 16 + 1], o1[16], o2[16];
            for (int i = 0; i < 16; i++)
                key[i] = (uint8_t)RND();

            for (int i = 0; i < n * 16; i++)
                buf[i] = (uint8_t)RND();
            
            polyval_t p1, p2;
            polyval_init(&p1, key); polyval_init(&p2, key);
            polyval_update_portable(&p1, buf, (size_t)n);
            polyval_update_clmul(&p2, buf, (size_t)n);
            polyval_final(&p1, o1); polyval_final(&p2, o2);
            
            if (memcmp(o1, o2, 16))
                upd_ok = 0;
        }
        CHECK(upd_ok, "CLMUL == portable in update(): 0..100 blocks random");

        /* polyval_update (automatic dispatch) must be the same result */
        polyval_init(&p, H); polyval_update(&p, X, 2); polyval_final(&p, got);
        hex2bin("f7a3b47b846119fae5b7866cf5e5b77e", expect, 16);
        CHECK(!memcmp(got, expect, 16), "polyval_update (automatic dispatch) == RFC");
    }

    printf(fails ? "\n%d FAILS)\n" : "\nall tests passed\n", fails);
    return fails != 0;
}