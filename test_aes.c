#include "aes.h"
#include <stdio.h>
#include <string.h>

static int hex2bin(const char *h, uint8_t *o, size_t n)
{
    for (size_t i = 0; i < n; i++)
    {
        unsigned v;

        if (sscanf(h + 2*i, "%2x", &v) != 1)
            return 0;
        
        o[i] = (uint8_t)v;
    }

    return 1;
}

static int check(const char *name, const char *key_hex, size_t klen, const char *pt_hex, const char *ct_hex)
{
    uint8_t key[32], pt[16], ct[16], got[16], back[16];

    hex2bin(key_hex, key, klen); hex2bin(pt_hex, pt, 16); hex2bin(ct_hex, ct, 16);

    aes_ctx_t c;
    
    if (!aes_ctx_init(&c, key, klen))
    {
        printf("FAIL %s: init\n", name);
        return 1;
    }

    int ok = aes_encrypt_block(&c, pt, got) && !memcmp(got, ct, 16) && aes_decrypt_block(&c, got, back) && !memcmp(back, pt, 16);

    printf("%s %s\n", ok ? "ok  " : "FAIL", name);

    aes_ctx_free(&c);
    return !ok;
}

int main(void)
{
    int fail = 0;

    /* FIPS-197, appendix C */
    fail |= check("AES-128 FIPS-197", "000102030405060708090a0b0c0d0e0f", 16,
                  "00112233445566778899aabbccddeeff", "69c4e0d86a7b0430d8cdb78070b4c55a");
    
    fail |= check("AES-256 FIPS-197", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", 32,
                  "00112233445566778899aabbccddeeff", "8ea2b7ca516745bfeafc49904b496089");
    
    /* key zero, block zero (classic vector) */
    fail |= check("AES-128 zero/zero", "00000000000000000000000000000000", 16,
                  "00000000000000000000000000000000", "66e94bd4ef8a2c3b884cfa59ca342b2e");

    /* batch: 8 blocks at once == 8 individual calls */
    uint8_t key[16], in[8*16], a[8*16], b[8*16];
    hex2bin("000102030405060708090a0b0c0d0e0f", key, 16);

    for (int i = 0; i < 8*16; i++)
    {
        in[i] = (uint8_t)(i * 7 + 3);
    }

    aes_ctx_t c;
    
    aes_ctx_init(&c, key, 16);
    aes_encrypt_blocks(&c, in, a, 8);
    
    for (int i = 0; i < 8; i++)
    {
        aes_encrypt_block(&c, in + 16*i, b + 16*i);
    }

    int ok = !memcmp(a, b, sizeof a);
    printf("%s lote == blocos individuais\n", ok ? "ok  " : "FAIL"); fail |= !ok;

    /* subkeys derivation (H and L) — only for inspection */
    uint8_t H[16], L[16];
    
    aes_derive_block(&c, 0, H);
    aes_derive_block(&c, 1, L);
    
    printf("H = "); for (int i = 0; i < 16; i++) printf("%02x", H[i]);
    printf("\nL = "); for (int i = 0; i < 16; i++) printf("%02x", L[i]); printf("\n");
    
    aes_ctx_free(&c);
    return fail;
}