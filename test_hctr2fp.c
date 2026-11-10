#include "hctr2fp.h"
#include "base_r.h"
#include "fpxctr.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, ...) do { if (cond) printf("ok   "); else { printf("FAIL "); fails++; } \
                              printf(__VA_ARGS__); printf("\n"); } while (0)

static uint64_t st = 0x0DDBA11CAFEF00D5ULL;
static uint64_t rnd(void) { st ^= st << 13; st ^= st >> 7; st ^= st << 17; return st; }
static u128 rnd128(void) { return ((u128)rnd() << 64) | rnd(); }

/* valid message: first block = encoding of a random u128; random tail */
static void make_msg(unsigned r, size_t k0, size_t len, u128 first, uint8_t *m)
{
    base_r_enc(first, k0, r, m);
    for (size_t i = k0; i < len; i++)
        m[i] = (uint8_t)(rnd() % r);
}

/* round-trip + valid digits; returns 1 if everything is ok */
static int roundtrip(const hctr2fp_t *h, size_t len, const char *tw, u128 first)
{
    uint8_t *pt = malloc(len), *ct = malloc(len), *dt = malloc(len);
    make_msg(h->r, h->k0, len, first, pt);
    size_t tl = tw ? strlen(tw) : 0;
    int ok = hctr2fp_encrypt(h, ct, pt, len, (const uint8_t *)tw, tl) == HCTR2FP_OK;
    
    for (size_t i = 0; i < len; i++)
        if (ct[i] >= h->r) ok = 0;
    
    ok = ok && hctr2fp_decrypt(h, dt, ct, len, (const uint8_t *)tw, tl) == HCTR2FP_OK;
    ok = ok && !memcmp(pt, dt, len);
    
    free(pt); free(ct); free(dt);
    return ok;
}

/* ===== Literal reference: builds whole Polyval message in a buffer and uses the PORTABLE 
Polyval implementation (independent of CLMUL dispatch and absorb_tail helper). ===== */
static void ref_hash(const uint8_t H[16], const uint8_t *T, size_t tl, const uint8_t *tail, size_t nl, uint8_t out[16])
{
    size_t tpad = (tl + 15) / 16 * 16, npad = (nl + 15) / 16 * 16;

    if (nl % 16)
        npad = (nl / 16) * 16 + 16;        /* remainder || 0x01 || zeros */
    
    uint8_t *buf = calloc(16 + tpad + npad + 16, 1);
    u128_to_le16((u128)tl * 16 + ((nl % 16 == 0) ? 2 : 3), buf);
    
    if (tl)
        memcpy(buf + 16, T, tl);

    if (nl)
        memcpy(buf + 16 + tpad, tail, nl);

    if (nl % 16)
        buf[16 + tpad + nl] = 0x01;

    polyval_t p; polyval_init(&p, H);
    polyval_update_portable(&p, buf, (16 + tpad + npad) / 16);
    polyval_final(&p, out);

    free(buf);
}

static void ref_encrypt(const aes_ctx_t *aes, unsigned r, const uint8_t *M, size_t len, const uint8_t *T, size_t tl, uint8_t *C)
{
    size_t k0 = base_r_k0(r), nl = len - k0;
    uint8_t H[16], L[16], hh[16], mm[16], uu[16], s[16];

    aes_derive_block(aes, 0, H);
    aes_derive_block(aes, 1, L);
    
    u128 m0;
    
    base_r_dec(M, k0, r, &m0);
    ref_hash(H, T, tl, M + k0, nl, hh);
    u128_to_le16(m0, mm);
    
    for (int i = 0; i < 16; i++)
        mm[i] ^= hh[i];
    
    aes_encrypt_block(aes, mm, uu);
    
    for (int i = 0; i < 16; i++)
        s[i] = mm[i] ^ uu[i] ^ L[i];
    
    fpxctr(aes, s, M + k0, C + k0, nl, r, FP_ENCRYPT);
    ref_hash(H, T, tl, C + k0, nl, hh);
    
    for (int i = 0; i < 16; i++)
        uu[i] ^= hh[i];
    
    base_r_enc(u128_from_le16(uu), k0, r, C);
}

int main(void)
{
    uint8_t key16[16], key32[32];
    for (int i = 0; i < 32; i++) key32[i] = (uint8_t)i;
    memset(key16, 0x42, 16);

    /* ---------- 1. k0 ---------- */
    struct { unsigned r; size_t k0; } kt[] = {{256,16},{10,39},{16,32},{64,22},{2,128}};
    int ok = 1;
    for (size_t i = 0; i < 5; i++) {
        hctr2fp_t h;
        hctr2fp_init(&h, key16, 16, kt[i].r);
        
        if (h.k0 != kt[i].k0)
            ok = 0;
        
        hctr2fp_free(&h);
    }

    CHECK(ok, "k0: r=256 -> 16, 10 -> 39, 16 -> 32, 64 -> 22, 2 -> 128");

    /* ---------- 2. round-trips ---------- */
    hctr2fp_t d10, h16, h64, h256, h94;
    hctr2fp_init(&d10, key16, 16, 10);
    hctr2fp_init(&h16, key16, 16, 16);
    hctr2fp_init(&h64, key16, 16, 64);
    hctr2fp_init(&h256, key16, 16, 256);
    hctr2fp_init(&h94, key16, 16, 94);
    
    CHECK(roundtrip(&d10, 39, "test_tweak", ((u128)0x0123456789ABCDEFULL << 64) | 0xFEDCBA9876543210ULL), "decimal, min length (39), tweak \"test_tweak\"");
    CHECK(roundtrip(&d10, 39 + 61, "user_id_12345", rnd128()), "decimal, 61 digit tail");
    CHECK(roundtrip(&h16, 32 + 32, "", rnd128()),  "hexadecimal, 32 tail, empty tweak");
    CHECK(roundtrip(&h64, 22 + 28, "some_context", rnd128()), "base 64, 28 digit tail");
    CHECK(roundtrip(&h94, 20 + 30, "test_radix_94", U128_MAX), "radix 94, first block = 2^128-1");
    CHECK(roundtrip(&h256, 64, "test", rnd128()), "radix 256, 64 bytes");

    int lens_ok = 1;
    size_t lens[] = {39, 40, 50, 64, 100, 127, 128, 129, 200};
    for (size_t i = 0; i < sizeof lens / sizeof *lens; i++)
        if (!roundtrip(&d10, lens[i], "length_test", rnd128())) lens_ok = 0;
    
    CHECK(lens_ok, "decimal, lengths 39..200");

    int vr_ok = 1;
    unsigned vr[] = {8, 10, 50, 96, 100, 150};
    size_t tails[] = {0, 10, 50, 100, 150};
    for (size_t a = 0; a < 6; a++) {
        hctr2fp_t h;
        hctr2fp_init(&h, key16, 16, vr[a]);
        for (size_t b = 0; b < 5; b++)
            if (!roundtrip(&h, h.k0 + tails[b], "radix_size", 0xDEADBEEFCAFEBABEULL))
                vr_ok = 0;
        
        hctr2fp_free(&h);
    }

    CHECK(vr_ok, "radices 8,10,50,96,100,150 x caudas 0,10,50,100,150");

    /* ---------- 3. different tweak / key, errors ---------- */
    uint8_t pt[50], c1[50], c2[50];
    make_msg(10, 39, 50, 123456789, pt);
    hctr2fp_encrypt(&d10, c1, pt, 50, (const uint8_t *)"tweak1", 6);
    hctr2fp_encrypt(&d10, c2, pt, 50, (const uint8_t *)"tweak2", 6);
    CHECK(memcmp(c1, c2, 50) != 0, "different tweaks -> different ciphertexts");

    uint8_t k1[16], k2[16]; memset(k1, 1, 16); memset(k2, 2, 16);
    hctr2fp_t a1, a2;
    hctr2fp_init(&a1, k1, 16, 10);
    hctr2fp_init(&a2, k2, 16, 10);
    hctr2fp_encrypt(&a1, c1, pt, 50, (const uint8_t *)"t", 1);
    hctr2fp_encrypt(&a2, c2, pt, 50, (const uint8_t *)"t", 1);
    CHECK(memcmp(c1, c2, 50) != 0, "different keys -> different ciphertexts");
    hctr2fp_free(&a1); hctr2fp_free(&a2);

    uint8_t shortm[5] = {1,2,3,4,5}, o[64];
    CHECK(hctr2fp_encrypt(&d10, o, shortm, 5, NULL, 0) == HCTR2FP_ERR_TOO_SHORT, "short message -> TOO_SHORT");
    uint8_t bad[50];
    
    for (int i = 0; i < 50; i++)
        bad[i] = (uint8_t)(i % 10);

    bad[25] = 10;
    CHECK(hctr2fp_encrypt(&d10, o, bad, 50, NULL, 0) == HCTR2FP_ERR_DIGIT, "digit 10 in base 10 -> DIGIT");
    
    uint8_t nines[47];
    memset(nines, 9, 47);
    CHECK(hctr2fp_encrypt(&d10, o, nines, 47, (const uint8_t *)"tweak", 5) == HCTR2FP_ERR_OVERFLOW && hctr2fp_decrypt(&d10, o, nines, 47, (const uint8_t *)"tweak", 5) == HCTR2FP_ERR_OVERFLOW, "first block >= 2^128 -> OVERFLOW (Enc and Dec)");
    
    uint8_t b64[22 + 5] = {0}; b64[21] = 4;
    CHECK(hctr2fp_encrypt(&h64, o, b64, 27, NULL, 0) == HCTR2FP_ERR_OVERFLOW, "base 64: most significant digit >= 4 -> OVERFLOW");

    uint8_t all255[64];
    memset(all255, 255, 64);
    
    uint8_t ct255[64], dt255[64];
    hctr2fp_encrypt(&h256, ct255, all255, 64, (const uint8_t *)"overflow-test", 13);
    hctr2fp_decrypt(&h256, dt255, ct255, 64, (const uint8_t *)"overflow-test", 13);
    CHECK(!memcmp(all255, dt255, 64), "radix 256, all bytes 255: round-trip");

    hctr2fp_t bad_h;
    CHECK(hctr2fp_init(&bad_h, key16, 16, 1) == HCTR2FP_ERR_PARAM && hctr2fp_init(&bad_h, key16, 16, 257) == HCTR2FP_ERR_PARAM && hctr2fp_init(&bad_h, key16, 15, 10) == HCTR2FP_ERR_PARAM, "init reject r=1, r=257 and 15 bytes key");

    /* ---------- 4. determinism ---------- */
    uint8_t keyseq[16];
    for (int i = 0; i < 16; i++)
        keyseq[i] = (uint8_t)i;
    
    hctr2fp_t kat;
    hctr2fp_init(&kat, keyseq, 16, 10);
    
    uint8_t kp[50], kc[50], kc2[50], kd[50];
    base_r_enc(((u128)0x0123456789ABCDEFULL << 64) | 0x0123456789ABCDEFULL, 39, 10, kp);
    
    for (int i = 0; i < 11; i++)
        kp[39 + i] = (uint8_t)(i % 10);
    
    const char *tw = "test_vector_001";
    hctr2fp_encrypt(&kat, kc,  kp, 50, (const uint8_t *)tw, strlen(tw));
    hctr2fp_encrypt(&kat, kc2, kp, 50, (const uint8_t *)tw, strlen(tw));
    hctr2fp_decrypt(&kat, kd,  kc, 50, (const uint8_t *)tw, strlen(tw));
    CHECK(!memcmp(kc, kc2, 50) && !memcmp(kd, kp, 50), "determinism and round-trip of test vector");
    
    printf("  VECTOR (r=10, AES-128, chave 00..0f, tweak \"test_vector_001\")\n  plain text: ");
    for (int i = 0; i < 50; i++)
        printf("%d", kp[i]);
    
    printf("\n  cipher text: ");
    for (int i = 0; i < 50; i++)
        printf("%d", kc[i]);
    
    printf("\n");
    hctr2fp_free(&kat);

    /* ---------- 5. scan: tweaks and tails of all sizes 0..40 ---------- */
    unsigned sw[] = {2, 3, 8, 10, 16, 64, 94, 256};
    int sweep = 1;
    for (size_t a = 0; a < sizeof sw / sizeof *sw; a++) {
        hctr2fp_t h;
        hctr2fp_init(&h, key16, 16, sw[a]);
        for (size_t tl = 0; tl <= 40; tl++) {
            uint8_t tw2[40];
            for (size_t i = 0; i < 40; i++)
                tw2[i] = (uint8_t)rnd();
            
            for (size_t nl = 0; nl <= 40; nl++) {
                size_t len = h.k0 + nl;
                uint8_t m[200], c[200], d[200];
                make_msg(sw[a], h.k0, len, rnd128(), m);
                if (hctr2fp_encrypt(&h, c, m, len, tw2, tl) != HCTR2FP_OK || hctr2fp_decrypt(&h, d, c, len, tw2, tl) != HCTR2FP_OK || memcmp(m, d, len))
                    sweep = 0;
            }
        }

        hctr2fp_free(&h);
    }

    CHECK(sweep, "round-trip: r in {2,3,8,10,16,64,94,256} x tweak 0..40 bytes x tail 0..40 digits");

    /* ---------- 6. AES-256 ---------- */
    hctr2fp_t e256;
    hctr2fp_init(&e256, key32, 32, 10);
    CHECK(roundtrip(&e256, 39 + 77, "aes256", rnd128()), "AES-256, decimal, cauda de 77");
    hctr2fp_free(&e256);

    /* ---------- 7. in-place ---------- */
    {
        uint8_t m[100], c[100], b[100];
        make_msg(10, 39, 100, rnd128(), m);
        hctr2fp_encrypt(&d10, c, m, 100, (const uint8_t *)"ip", 2);
        memcpy(b, m, 100);
        hctr2fp_encrypt(&d10, b, b, 100, (const uint8_t *)"ip", 2);
        int e = !memcmp(b, c, 100);
        hctr2fp_decrypt(&d10, b, b, 100, (const uint8_t *)"ip", 2);
        CHECK(e && !memcmp(b, m, 100), "in-place (dst == src) em Enc e Dec");
    }

    /* ---------- 8. Literal reference (Polyval portable, message build in buffer) ---------- */
    {
        int ref_ok = 1;
        unsigned rr[] = {2, 10, 16, 36, 64, 94, 256};
        size_t tls[] = {0, 1, 15, 16, 17, 33};
        size_t nls[] = {0, 1, 15, 16, 17, 31, 32, 100};
        for (size_t a = 0; a < 7; a++) {
            hctr2fp_t h;
            hctr2fp_init(&h, key32, 32, rr[a]);
            for (size_t i = 0; i < 6; i++)
                for (size_t j = 0; j < 8; j++) {
                    uint8_t T[40], m[300], c1b[300], c2b[300];
                    for (int q = 0; q < 40; q++)
                        T[q] = (uint8_t)rnd();
                    
                    size_t len = h.k0 + nls[j];
                    make_msg(rr[a], h.k0, len, rnd128(), m);
                    hctr2fp_encrypt(&h, c1b, m, len, T, tls[i]);
                    ref_encrypt(&h.aes, rr[a], m, len, T, tls[i], c2b);
                    if (memcmp(c1b, c2b, len))
                        ref_ok = 0;
                }

            hctr2fp_free(&h);
        }

        CHECK(ref_ok, "Enc == independent reference implementation (Polyval portable)");
    }

    /* ---------- 9. large block diffusion ---------- */
    {
        int d1 = 1, d2 = 1, d3 = 1;
        for (int t = 0; t < 200; t++) {
            uint8_t m[69], m2[69], c[69], cc[69];
            make_msg(10, 39, 69, rnd128(), m);
            /* (a) switch the last digit changes ciphertext first block */
            memcpy(m2, m, 69); m2[68] = (uint8_t)((m2[68] + 1) % 10);
            hctr2fp_encrypt(&d10, c, m, 69, (const uint8_t *)"x", 1);
            hctr2fp_encrypt(&d10, cc, m2, 69, (const uint8_t *)"x", 1);
            if (!memcmp(c, cc, 39)) d1 = 0;
            /* (b) switch the first digit changes the tail of the ciphertext */
            memcpy(m2, m, 69); m2[0] = (uint8_t)((m2[0] + 1) % 10);
            /* keeps valid domain: if overflow 2^128, skip this case */
            u128 v; if (!base_r_dec(m2, 39, 10, &v)) continue;
            hctr2fp_encrypt(&d10, cc, m2, 69, (const uint8_t *)"x", 1);
            if (!memcmp(c + 39, cc + 39, 30)) d2 = 0;
            /* (c) switch 1 bit of the tweak changes the first block */
            uint8_t tw3[1] = {'x' ^ 1};
            hctr2fp_encrypt(&d10, cc, m, 69, tw3, 1);
            if (!memcmp(c, cc, 39)) d3 = 0;
        }
        CHECK(d1, "diffusion: changing the last digit changes the first ciphertext block");
        CHECK(d2, "diffusion: changing the first digit changes the tail of the ciphertext");
        CHECK(d3, "diffusion: changing 1 bit of the tweak changes the first ciphertext block");
    }

    hctr2fp_free(&d10); hctr2fp_free(&h16); hctr2fp_free(&h64);
    hctr2fp_free(&h256); hctr2fp_free(&h94);
    printf(fails ? "\n%d FAILS)\n" : "\nall tests passed\n", fails);
    return fails != 0;
}