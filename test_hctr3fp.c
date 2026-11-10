#include "hctr3fp.h"
#include "hctr2fp.h"
#include "fpelk.h"
#include "base_r.h"
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, ...) do { if (cond) printf("ok   "); else { printf("FAIL "); fails++; } \
                              printf(__VA_ARGS__); printf("\n"); } while (0)

static uint64_t st = 0x3C6EF372FE94F82BULL;

static uint64_t rnd(void)
{
    st ^= st << 13;
    st ^= st >> 7;
    st ^= st << 17;
    return st;
}

static u128 rnd128(void) { return ((u128)rnd() << 64) | rnd(); }

static void make_msg(unsigned r, size_t k0, size_t len, u128 first, uint8_t *m)
{
    base_r_enc(first, k0, r, m);
    for (size_t i = k0; i < len; i++)
        m[i] = (uint8_t)(rnd() % r);
}

static int roundtrip(const hctr3fp_t *h, size_t len, const char *tw, u128 first)
{
    uint8_t *pt = malloc(len), *ct = malloc(len), *dt = malloc(len);
    make_msg(h->r, h->k0, len, first, pt);
    size_t tl = tw ? strlen(tw) : 0;
    int ok = hctr3fp_encrypt(h, ct, pt, len, (const uint8_t *)tw, tl) == HCTR3FP_OK;
    
    for (size_t i = 0; i < len; i++)
        if (ct[i] >= h->r)
            ok = 0;

    ok = ok && hctr3fp_decrypt(h, dt, ct, len, (const uint8_t *)tw, tl) == HCTR3FP_OK;
    ok = ok && !memcmp(pt, dt, len);
    
    free(pt); free(ct); free(dt);
    return ok;
}

/* ===== Literal references ===== */

static void ref_lfsr(uint8_t s[16])
{
    uint8_t msb = s[15] >> 7, mask = (uint8_t)-msb, carry = 0;
    
    for (int i = 0; i < 16; i++) {
        uint8_t nc = (s[i] & 0x80) >> 7; 
        s[i] = (uint8_t)((s[i] << 1) | carry);
        carry = nc;
    }

    s[0] ^= 0x87 & mask;
}

static void ref_fpelk(const aes_ctx_t *c, const uint8_t S[16], const uint8_t *N, uint8_t *V, size_t m, unsigned r, int enc)
{
    int pow2 = (r & (r - 1)) == 0;
    unsigned b = pow2 ? (unsigned)__builtin_ctz(r) : 0;

    size_t dpb = pow2 ? 128 / b : 1;
    uint8_t lf[16]; memcpy(lf, S, 16);

    for (size_t i = 0; i < m; i += dpb) {
        uint8_t blk[16]; memcpy(blk, lf, 16); ref_lfsr(lf);
        aes_encrypt_block(c, blk, blk);
        u128 ks = u128_from_le16(blk);
        for (size_t j = 0; j < dpb && i + j < m; j++) {
            unsigned kd = pow2 ? (unsigned)((ks >> (j * b)) & (r - 1)) : (unsigned)(ks % r);
            V[i + j] = (uint8_t)(enc ? (N[i + j] + kd) % r : (N[i + j] + r - kd) % r);
        }
    }
}

static void ref_hash3(const uint8_t Kh[16], const uint8_t t16[16], size_t tl, const uint8_t *tail, size_t nl, uint8_t out[16])
{
    size_t npad = (nl % 16) ? (nl / 16) * 16 + 16 : nl;
    uint8_t *buf = calloc(32 + npad + 16, 1);
    u128_to_le16((u128)tl * 16 + ((nl % 16 == 0) ? 2 : 3), buf);
    memcpy(buf + 16, t16, 16);
    
    if (nl)
        memcpy(buf + 32, tail, nl);
    
    if (nl % 16)
        buf[32 + nl] = 0x01;
    
    polyval_t p;
    polyval_init(&p, Kh);
    polyval_update_portable(&p, buf, (32 + npad) / 16);
    polyval_final(&p, out);
    free(buf);
}

static void ref_encrypt3(const uint8_t *key, size_t klen, unsigned r, const uint8_t *M, size_t len, const uint8_t *T, size_t tl, uint8_t *C)
{
    size_t k0 = base_r_k0(r), nl = len - k0;
    aes_ctx_t K, E;
    aes_ctx_init(&K, key, klen);
    uint8_t zero[16] = {0}, ones[16], one_end[16] = {0}, kek[32], Kh[16], L[16];
    memset(ones, 1, 16); one_end[15] = 1;
    aes_encrypt_block(&K, zero, kek);
    
    if (klen == 32)
        aes_encrypt_block(&K, ones, kek + 16);
    
    aes_ctx_init(&E, kek, klen);
    aes_encrypt_block(&E, zero, Kh);
    aes_encrypt_block(&E, one_end, L);

    uint8_t md[32]; unsigned ml = 0; uint8_t emp = 0;
    EVP_Digest(tl ? T : &emp, tl, md, &ml, EVP_sha256(), NULL);

    uint8_t hh[16], mm[16], uu[16], s[16];
    u128 m0;
    base_r_dec(M, k0, r, &m0);
    ref_hash3(Kh, md, tl, M + k0, nl, hh);
    u128_to_le16(m0, mm);
    
    for (int i = 0; i < 16; i++)
        mm[i] ^= hh[i];
    
    aes_encrypt_block(&K, mm, uu);

    for (int i = 0; i < 16; i++)
        s[i] = mm[i] ^ uu[i] ^ L[i];
    
    ref_fpelk(&E, s, M + k0, C + k0, nl, r, 1);
    ref_hash3(Kh, md, tl, C + k0, nl, hh);

    for (int i = 0; i < 16; i++)
        uu[i] ^= hh[i];

    base_r_enc(u128_from_le16(uu), k0, r, C);
    aes_ctx_free(&K); aes_ctx_free(&E);
}

int main(void)
{
    uint8_t key16[16], key32[32];
    for (int i = 0; i < 32; i++)
        key32[i] = (uint8_t)i;
    
    memset(key16, 0x42, 16);

    /* ---------- LFSR ---------- */
    {
        int ok = 1;
        for (int t = 0; t < 100000; t++) {
            u128 s = rnd128();
            uint8_t b[16], rb[16];
            
            u128_to_le16(s, b);
            memcpy(rb, b, 16);
            ref_lfsr(rb);
            
            u128 n = fpelk_lfsr_next(s);
            uint8_t nb[16];
            u128_to_le16(n, nb);
            if (memcmp(nb, rb, 16))
                ok = 0;
        }

        CHECK(ok, "LFSR (u128) == LFSR byte by byte, 100.000 random states");
        CHECK(fpelk_lfsr_next(1) == 2 && fpelk_lfsr_next((u128)1 << 127) == 0x87 && fpelk_lfsr_next(0) == 0, "LFSR: 1 -> 2; bit 127 -> 0x87; 0 -> 0");
        
        u128 a = 1;
        int distinct = 1;
        
        for (int i = 0; i < 1000; i++) {
            u128 b = fpelk_lfsr_next(a);
            
            if (b == a)
                distinct = 0;
            
            a = b;
        }
        CHECK(distinct, "LFSR: estados consecutivos diferentes");
    }

    /* ---------- fpELK == literal reference ---------- */
    {
        aes_ctx_t c;
        aes_ctx_init(&c, key32, 32);
        uint8_t S[16];
        
        for (int i = 0; i < 16; i++)
            S[i] = (uint8_t)rnd();

        size_t lens[] = {0,1,2,15,16,17,21,22,32,33,63,64,65,128,129,300};
        int match = 1, rt = 1;
        for (unsigned r = 2; r <= 256; r++)
            for (size_t li = 0; li < sizeof lens / sizeof *lens; li++) {
                size_t m = lens[li];
                uint8_t *N = malloc(m + 1), *A = malloc(m + 1), *B = malloc(m + 1);
                for (size_t i = 0; i < m; i++)
                    N[i] = (uint8_t)(rnd() % r);

                for (int dir = 0; dir < 2; dir++) {
                    ref_fpelk(&c, S, N, A, m, r, dir == 0);
                    if (!fpelk(&c, S, N, B, m, r, (fp_mode_t)dir) || memcmp(A, B, m))
                        match = 0;
                }

                fpelk(&c, S, N, A, m, r, FP_ENCRYPT);
                fpelk(&c, S, A, B, m, r, FP_DECRYPT);
                
                if (memcmp(N, B, m))
                    rt = 0;
                
                free(N); free(A); free(B);
            }
        CHECK(match, "fpELK == literal reference (r = 2..256, 16 lengths)");
        CHECK(rt, "fpELK: decrypt(encrypt(x)) == x");
        uint8_t z[64] = {0}, o[64];
        CHECK(!fpelk(&c, S, z, o, 4, 1, FP_ENCRYPT) && !fpelk(&c, S, z, o, 4, 257, FP_ENCRYPT), "fpELK rejects r = 1 and r = 257");
        aes_ctx_free(&c);
    }

    /* ---------- k0 and round-trips ---------- */
    hctr3fp_t d10, h16, h64, h94;
    hctr3fp_init(&d10, key16, 16, 10);
    hctr3fp_init(&h16, key16, 16, 16);
    hctr3fp_init(&h64, key16, 16, 64);
    hctr3fp_init(&h94, key16, 16, 94);
    
    CHECK(d10.k0 == 39 && h16.k0 == 32 && h64.k0 == 22, "k0: 10 -> 39, 16 -> 32, 64 -> 22");
    CHECK(roundtrip(&d10, 39, "test_tweak", ((u128)0x0123456789ABCDEFULL << 64) | 0xFEDCBA9876543210ULL), "decimal, min length (39)");
    CHECK(roundtrip(&d10, 39 + 61, "user_id_12345", rnd128()), "decimal, tail of 61");
    CHECK(roundtrip(&h16, 32 + 32, "", rnd128()), "hexadecimal, tail of 32, empty tweak");
    CHECK(roundtrip(&h64, 22 + 28, "some_context", rnd128()), "base 64, tail of 28");
    CHECK(roundtrip(&h94, 20 + 30, "test_radix_94", U128_MAX), "radix 94, first block = 2^128-1");

    int lens_ok = 1;
    size_t lens2[] = {39, 40, 50, 64, 100, 127, 128, 129, 200};
    for (size_t i = 0; i < sizeof lens2 / sizeof *lens2; i++)
        if (!roundtrip(&d10, lens2[i], "length_test", rnd128()))
            lens_ok = 0;
    CHECK(lens_ok, "decimal, lengths 39..200");

    int vr_ok = 1;
    unsigned vr[] = {8, 10, 50, 96, 100, 150};
    size_t tails[] = {0, 10, 50, 100, 150};
    for (size_t a = 0; a < 6; a++) {
        hctr3fp_t h;
        hctr3fp_init(&h, key16, 16, vr[a]);
        for (size_t b = 0; b < 5; b++)
            if (!roundtrip(&h, h.k0 + tails[b], "radix_size", 0xDEADBEEFCAFEBABEULL))
                vr_ok = 0;
        hctr3fp_free(&h);
    }
    CHECK(vr_ok, "radix 8,10,50,96,100,150 x tails 0,10,50,100,150");

    {   /* AES-256 */
        uint8_t k33[32];
        memset(k33, 0x33, 32);
        hctr3fp_t e;
        hctr3fp_init(&e, k33, 32, 10);
        CHECK(roundtrip(&e, 39 + 50, "aes256_test", rnd128()), "AES-256, decimal, tail of 50");
        hctr3fp_free(&e);
    }

    {   /* large tweak (> 64 bytes) and different tweaks */
        hctr3fp_t h; uint8_t kb[16]; memset(kb, 0xBB, 16); hctr3fp_init(&h, kb, 16, 16);
        const char *lt1 = "This is a very long tweak that exceeds the SHA-256 block size of 64 bytes. "
                          "It should be handled correctly by the SHA-256 hashing mechanism in HCTR3.";
        const char *lt2 = "This is a different very long tweak that also exceeds the SHA-256 block size. "
                          "It should produce a completely different ciphertext even though it is similar.";
        uint8_t pt[52], c1[52], c2[52];
        make_msg(16, 32, 52, rnd128(), pt);
        int e1 = hctr3fp_encrypt(&h, c1, pt, 52, (const uint8_t *)lt1, strlen(lt1)) == HCTR3FP_OK;
        int e2 = hctr3fp_encrypt(&h, c2, pt, 52, (const uint8_t *)lt2, strlen(lt2)) == HCTR3FP_OK;
        uint8_t dt[52];
        int d = hctr3fp_decrypt(&h, dt, c1, 52, (const uint8_t *)lt1, strlen(lt1)) == HCTR3FP_OK && !memcmp(dt, pt, 52);
        CHECK(e1 && e2 && d && memcmp(c1, c2, 52) != 0, "large tweaks: round-trip with different tweaks -> different outputs");
        hctr3fp_free(&h);
    }

    /* ---------- different tweaks / keys, errors ---------- */
    uint8_t pt[50], c1[50], c2[50], o[64];
    make_msg(10, 39, 50, 123456789, pt);
    hctr3fp_encrypt(&d10, c1, pt, 50, (const uint8_t *)"tweak1", 6);
    hctr3fp_encrypt(&d10, c2, pt, 50, (const uint8_t *)"tweak2", 6);
    CHECK(memcmp(c1, c2, 50) != 0, "different tweaks -> different ciphertexts");
    {
        uint8_t k1[16], k2[16];
        memset(k1, 1, 16);
        memset(k2, 2, 16);
        
        hctr3fp_t a1, a2;
        hctr3fp_init(&a1, k1, 16, 10);
        hctr3fp_init(&a2, k2, 16, 10);
        hctr3fp_encrypt(&a1, c1, pt, 50, (const uint8_t *)"t", 1);
        hctr3fp_encrypt(&a2, c2, pt, 50, (const uint8_t *)"t", 1);
        CHECK(memcmp(c1, c2, 50) != 0, "different keys -> different ciphertexts");
        hctr3fp_free(&a1); hctr3fp_free(&a2);
    }
    uint8_t shortm[5] = {1,2,3,4,5};
    CHECK(hctr3fp_encrypt(&d10, o, shortm, 5, NULL, 0) == HCTR3FP_ERR_TOO_SHORT, "short message -> TOO_SHORT");
    uint8_t bad[50];
    for (int i = 0; i < 50; i++)
        bad[i] = (uint8_t)(i % 10);

    bad[25] = 10;
    CHECK(hctr3fp_encrypt(&d10, o, bad, 50, NULL, 0) == HCTR3FP_ERR_DIGIT, "digit 10 in base 10 -> DIGIT");
    
    uint8_t s63[30];
    memset(s63, 63, 30);
    
    CHECK(hctr3fp_encrypt(&h64, o, s63, 30, (const uint8_t *)"tweak", 5) == HCTR3FP_ERR_OVERFLOW && hctr3fp_decrypt(&h64, o, s63, 30, (const uint8_t *)"tweak", 5) == HCTR3FP_ERR_OVERFLOW, "base 64, first block >= 2^128 -> OVERFLOW (Enc and Dec)");
    hctr3fp_t bad_h;
    CHECK(hctr3fp_init(&bad_h, key16, 16, 1) == HCTR3FP_ERR_PARAM && hctr3fp_init(&bad_h, key16, 16, 257) == HCTR3FP_ERR_PARAM && hctr3fp_init(&bad_h, key16, 15, 10) == HCTR3FP_ERR_PARAM, "init reject r=1, r=257 and key of 15 bytes");

    /* ---------- HCTR3-FP != HCTR2-FP ---------- */
    {
        uint8_t k88[16];
        memset(k88, 0x88, 16);
        
        hctr2fp_t c2h;
        hctr3fp_t c3h;
        
        hctr2fp_init(&c2h, k88, 16, 10);
        hctr3fp_init(&c3h, k88, 16, 10);
        
        uint8_t m[69], x2[69], x3[69];
        make_msg(10, 39, 69, 0xABCDEF0123456789ULL, m);
        hctr2fp_encrypt(&c2h, x2, m, 69, (const uint8_t *)"compare_test", 12);
        hctr3fp_encrypt(&c3h, x3, m, 69, (const uint8_t *)"compare_test", 12);
        CHECK(memcmp(x2, x3, 69) != 0, "HCTR3-FP and HCTR2-FP produces different outputs");
        hctr2fp_free(&c2h); hctr3fp_free(&c3h);
    }

    /* ---------- determinism + vector ---------- */
    {
        uint8_t keyseq[16];
        for (int i = 0; i < 16; i++)
            keyseq[i] = (uint8_t)i;
        
        hctr3fp_t kat;
        hctr3fp_init(&kat, keyseq, 16, 10);
        
        uint8_t kp[50], kc[50], kc2[50], kd[50];
        
        base_r_enc(((u128)0x0123456789ABCDEFULL << 64) | 0x0123456789ABCDEFULL, 39, 10, kp);
        
        for (int i = 0; i < 11; i++)
            kp[39 + i] = (uint8_t)(i % 10);
        
        const char *tw = "test_vector_001";
        
        hctr3fp_encrypt(&kat, kc,  kp, 50, (const uint8_t *)tw, strlen(tw));
        hctr3fp_encrypt(&kat, kc2, kp, 50, (const uint8_t *)tw, strlen(tw));
        hctr3fp_decrypt(&kat, kd,  kc, 50, (const uint8_t *)tw, strlen(tw));
        CHECK(!memcmp(kc, kc2, 50) && !memcmp(kd, kp, 50), "determinism and round-trip of test vector");
        
        printf("  VECTOR HCTR3-FP (r=10, AES-128, key 00..0f, tweak \"test_vector_001\")\n  cipher text: ");
        for (int i = 0; i < 50; i++)
            printf("%d", kc[i]);
        
        printf("\n");
        hctr3fp_free(&kat);
    }

    /* ---------- scan: tweak 0..40 x tail 0..40, several radix ---------- */
    {
        unsigned sw[] = {2, 3, 8, 10, 16, 64, 94, 256};
        int sweep = 1;
        for (size_t a = 0; a < sizeof sw / sizeof *sw; a++) {
            hctr3fp_t h;
            hctr3fp_init(&h, key16, 16, sw[a]);
            
            for (size_t tl = 0; tl <= 40; tl++) {
                uint8_t tw2[40];
                for (size_t i = 0; i < 40; i++)
                    tw2[i] = (uint8_t)rnd();

                for (size_t nl = 0; nl <= 40; nl++) {
                    size_t len = h.k0 + nl;
                    uint8_t m[200], c[200], d[200];
                    make_msg(sw[a], h.k0, len, rnd128(), m);
                    
                    if (hctr3fp_encrypt(&h, c, m, len, tw2, tl) != HCTR3FP_OK || hctr3fp_decrypt(&h, d, c, len, tw2, tl) != HCTR3FP_OK || memcmp(m, d, len))
                        sweep = 0;
                }
            }
            hctr3fp_free(&h);
        }
        CHECK(sweep, "round-trip: r in {2,3,8,10,16,64,94,256} x tweak 0..40 x tail 0..40");
    }

    /* ---------- in-place ---------- */
    {
        uint8_t m[100], c[100], b[100];
        make_msg(10, 39, 100, rnd128(), m);
        hctr3fp_encrypt(&d10, c, m, 100, (const uint8_t *)"ip", 2);
        memcpy(b, m, 100);
        hctr3fp_encrypt(&d10, b, b, 100, (const uint8_t *)"ip", 2);
        int e = !memcmp(b, c, 100);
        hctr3fp_decrypt(&d10, b, b, 100, (const uint8_t *)"ip", 2);
        CHECK(e && !memcmp(b, m, 100), "in-place (dst == src) in Enc and Dec");
    }

    /* ---------- literal reference complete (AES-128 and AES-256) ---------- */
    {
        int ref_ok = 1;
        unsigned rr[] = {2, 10, 16, 36, 64, 94, 256};
        size_t tls[] = {0, 1, 15, 16, 17, 33, 70};
        size_t nls[] = {0, 1, 15, 16, 17, 31, 32, 100};
        
        for (int kk = 0; kk < 2; kk++) {
            const uint8_t *key = kk ? key32 : key16; size_t klen = kk ? 32 : 16;
            
            for (size_t a = 0; a < 7; a++) {
                hctr3fp_t h;
                hctr3fp_init(&h, key, klen, rr[a]);
                
                for (size_t i = 0; i < 7; i++)
                    for (size_t j = 0; j < 8; j++) {
                        uint8_t T[80], m[300], x[300], y[300];
                        
                        for (int q = 0; q < 80; q++)
                            T[q] = (uint8_t)rnd();
                        
                        size_t len = h.k0 + nls[j];
                        make_msg(rr[a], h.k0, len, rnd128(), m);
                        hctr3fp_encrypt(&h, x, m, len, T, tls[i]);
                        ref_encrypt3(key, klen, rr[a], m, len, T, tls[i], y);
                        if (memcmp(x, y, len))
                            ref_ok = 0;
                    }
                hctr3fp_free(&h);
            }
        }
        CHECK(ref_ok, "Enc == literal reference");
    }

    /* ---------- large block diffusion ---------- */
    {
        int d1 = 1, d2 = 1, d3 = 1;
        for (int t = 0; t < 200; t++) {
            uint8_t m[69], m2[69], c[69], cc[69];
            make_msg(10, 39, 69, rnd128(), m);
            memcpy(m2, m, 69); m2[68] = (uint8_t)((m2[68] + 1) % 10);
            hctr3fp_encrypt(&d10, c, m, 69, (const uint8_t *)"x", 1);
            hctr3fp_encrypt(&d10, cc, m2, 69, (const uint8_t *)"x", 1);
            
            if (!memcmp(c, cc, 39))
                d1 = 0;
            
            memcpy(m2, m, 69);
            m2[0] = (uint8_t)((m2[0] + 1) % 10);
            u128 v;
            
            if (!base_r_dec(m2, 39, 10, &v))
                continue;
            
            hctr3fp_encrypt(&d10, cc, m2, 69, (const uint8_t *)"x", 1);
            
            if (!memcmp(c + 39, cc + 39, 30))
                d2 = 0;

            uint8_t tw3[1] = {'x' ^ 1};
            hctr3fp_encrypt(&d10, cc, m, 69, tw3, 1);
            if (!memcmp(c, cc, 39))
                d3 = 0;
        }
        CHECK(d1, "large block diffusion: changing the last digit changes the first encrypted block");
        CHECK(d2, "large block diffusion: changing the first digit changes the tail encrypted");
        CHECK(d3, "large block diffusion: changing 1 bit of the tweak changes the first encrypted block");
    }

    hctr3fp_free(&d10); hctr3fp_free(&h16); hctr3fp_free(&h64); hctr3fp_free(&h94);
    printf(fails ? "\n%d FAILS\n" : "\nall tests passed\n", fails);
    return fails != 0;
}