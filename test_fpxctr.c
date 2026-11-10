#include "fpxctr.h"
#include "base_r.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, ...) do { if (cond) printf("ok   "); else { printf("FAIL "); fails++; } \
                              printf(__VA_ARGS__); printf("\n"); } while (0)

static uint64_t st = 0xA5A5F00DDEADBEEFULL;
static uint64_t rnd(void) { st ^= st << 13; st ^= st >> 7; st ^= st << 17; return st; }

/* Reference: Algorithm 1 of paper, literal (one AES per block, no batching). */
static void ref_fpxctr(const aes_ctx_t *c, const uint8_t S[16], const uint8_t *N, uint8_t *V, size_t m, unsigned r, int enc)
{
    int pow2 = (r & (r - 1)) == 0;
    unsigned b = pow2 ? (unsigned)__builtin_ctz(r) : 0;
    size_t dpb = pow2 ? 128 / b : 1;
    uint64_t counter = 1;

    for (size_t i = 0; i < m; i += dpb, counter++) {
        uint8_t blk[16] = {0};

        for (int k = 0; k < 8; k++)
            blk[k] = (uint8_t)(counter >> (8 * k));

        for (int k = 0; k < 16; k++)
            blk[k] ^= S[k];
        
        aes_encrypt_block(c, blk, blk);
        
        u128 ks = u128_from_le16(blk);
        
        for (size_t j = 0; j < dpb && i + j < m; j++) {
            unsigned kd = pow2 ? (unsigned)((ks >> (j * b)) & (r - 1)) : (unsigned)(ks % r);
            V[i + j] = (uint8_t)(enc ? (N[i + j] + kd) % r : (N[i + j] + r - kd) % r);
        }
    }
}

static void block_for(const aes_ctx_t *c, const uint8_t S[16], uint64_t counter, uint8_t out[16])
{
    memset(out, 0, 16);
    for (int k = 0; k < 8; k++)
        out[k] = (uint8_t)(counter >> (8 * k));
    
    for (int k = 0; k < 16; k++)
        out[k] ^= S[k];

    aes_encrypt_block(c, out, out);
}

int main(void)
{
    uint8_t key32[32], S[16];

    for (int i = 0; i < 32; i++)
        key32[i] = (uint8_t)rnd();

    for (int i = 0; i < 16; i++)
        S[i] = (uint8_t)rnd();

    aes_ctx_t c128, c256;
    aes_ctx_init(&c128, key32, 16);
    aes_ctx_init(&c256, key32, 32);

    /* ---- 1. Independent checks of keystream format (m = zeros) ---- */
    uint8_t zeros[64] = {0}, out[64], blk1[16], blk2[16];
    block_for(&c128, S, 1, blk1);
    block_for(&c128, S, 2, blk2);

    /* r = 256: digit j = byte j of block; second block uses counter 2 */
    fpxctr(&c128, S, zeros, out, 32, 256, FP_ENCRYPT);
    CHECK(!memcmp(out, blk1, 16) && !memcmp(out + 16, blk2, 16),
          "r=256: keystream = AES(counter||0 xor S), counters 1 e 2");

    /* r = 16: digit 2i = low nibble of byte i; digit 2i+1 = nibble high */
    fpxctr(&c128, S, zeros, out, 32, 16, FP_ENCRYPT);
    int ok = 1;
    for (int i = 0; i < 16; i++)
        if (out[2*i] != (blk1[i] & 0xF) || out[2*i+1] != (blk1[i] >> 4))
            ok = 0;
    
    CHECK(ok, "r=16: 32 digits per block, low nibble first (little-endian)");

    /* r = 16, 33 digits: the 33rd comes from the block with counter 2 */
    fpxctr(&c128, S, zeros, out, 33, 16, FP_ENCRYPT);
    CHECK(out[32] == (blk2[0] & 0xF), "r=16: the 33rd digit uses counter 2");

    /* r = 10: digit i = (block of counter i+1 as little-endian integer) mod 10.
     * Verified with base_r_enc (another module): digit 0 of the encoding = value mod 10. */
    fpxctr(&c128, S, zeros, out, 5, 10, FP_ENCRYPT);
    ok = 1;
    for (int i = 0; i < 5; i++) {
        uint8_t b[16], dg[39];
        block_for(&c128, S, (uint64_t)i + 1, b);
        base_r_enc(u128_from_le16(b), 39, 10, dg);
        
        if (out[i] != dg[0])
            ok = 0;
    }

    CHECK(ok, "r=10: one block per digit, digit = block mod 10 (verified with base_r_enc)");

    /* r = 64: 21 digits per block (126 bits used) */
    fpxctr(&c128, S, zeros, out, 22, 64, FP_ENCRYPT);
    u128 w = u128_from_le16(blk1);
    ok = 1;
    for (int j = 0; j < 21; j++)
        if (out[j] != (unsigned)((w >> (6 * j)) & 63))
        ok = 0;
    
    u128 w2 = u128_from_le16(blk2);
    
    if (out[21] != (unsigned)(w2 & 63))
        ok = 0;
    
    CHECK(ok, "r=64: 21 digits per block; the 22nd comes from counter 2");

    /* ---- 2. Batch == literal reference, all radix ---- */
    size_t lens[] = {0,1,2,3,15,16,17,21,22,31,32,33,63,64,65,127,128,129,300};
    int match = 1, rt = 1, range = 1, inplace = 1;
    
    for (int k = 0; k < 2 && 1; k++) {
        const aes_ctx_t *cc = k ? &c256 : &c128;
        
        for (unsigned r = 2; r <= 256; r++) {
            for (size_t li = 0; li < sizeof lens / sizeof *lens; li++) {
                size_t m = lens[li];
                uint8_t *N = malloc(m + 1), *A = malloc(m + 1), *B = malloc(m + 1), *D = malloc(m + 1);
                
                for (size_t i = 0; i < m; i++)
                    N[i] = (uint8_t)(rnd() % r);
                
                for (int dir = 0; dir < 2; dir++) {
                    ref_fpxctr(cc, S, N, A, m, r, dir == 0);
                    if (!fpxctr(cc, S, N, B, m, r, (fp_mode_t)dir))
                        match = 0;
                    
                    if (memcmp(A, B, m))
                        match = 0;
                }

                /* round-trip */
                fpxctr(cc, S, N, A, m, r, FP_ENCRYPT);
                fpxctr(cc, S, A, B, m, r, FP_DECRYPT);
                
                if (memcmp(N, B, m)) rt = 0;
                for (size_t i = 0; i < m; i++)
                    if (A[i] >= r)
                        range = 0;
                
                /* in-place */
                memcpy(D, N, m);
                fpxctr(cc, S, D, D, m, r, FP_ENCRYPT);
                
                if (memcmp(A, D, m))
                    inplace = 0;

                free(N); free(A); free(B); free(D);
            }
        }
    }

    CHECK(match,   "fpxctr == literal reference (AES-128 and AES-256, r = 2..256, 19 sizes)");
    CHECK(rt,      "decrypt(encrypt(x)) == x (r = 2..256, AES-128 and AES-256)");
    CHECK(range,   "all output digits are in [0, r)");
    CHECK(inplace, "src == dst (in-place) gives the same result");

    /* ---- 3. Long messages (cross batches of 64 blocks) ---- */
    unsigned rl[] = {10, 16, 64, 85, 255};
    int longok = 1;
    
    for (size_t q = 0; q < sizeof rl / sizeof *rl; q++) {
        size_t m = 5000;
        uint8_t *N = malloc(m), *A = malloc(m), *B = malloc(m);
        
        for (size_t i = 0; i < m; i++)
            N[i] = (uint8_t)(rnd() % rl[q]);
        
        ref_fpxctr(&c128, S, N, A, m, rl[q], 1);
        fpxctr(&c128, S, N, B, m, rl[q], FP_ENCRYPT);
        if (memcmp(A, B, m))
            longok = 0;
        
        free(N); free(A); free(B);
    }

    CHECK(longok, "5000 digits (various batches) == reference, r = 10, 16, 64, 85, 255");

    /* ---- 4. Invalid inputs ---- */
    uint8_t bad[4] = {1, 2, 10, 3};
    CHECK(!fpxctr(&c128, S, bad, out, 4, 10, FP_ENCRYPT), "digit 10 in base 10 is rejected");
    CHECK(!fpxctr(&c128, S, zeros, out, 4, 1, FP_ENCRYPT),   "r = 1 is rejected");
    CHECK(!fpxctr(&c128, S, zeros, out, 4, 257, FP_ENCRYPT), "r = 257 is rejected");
    CHECK(fpxctr(&c128, S, zeros, out, 0, 10, FP_ENCRYPT),   "m = 0 is accepted (empty tail)");

    /* ---- 5. Different seeds or keys give different keystreams ---- */
    uint8_t S2[16]; memcpy(S2, S, 16); S2[0] ^= 1;
    uint8_t o1[64], o2[64];
    fpxctr(&c128, S,  zeros, o1, 64, 10, FP_ENCRYPT);
    fpxctr(&c128, S2, zeros, o2, 64, 10, FP_ENCRYPT);
    CHECK(memcmp(o1, o2, 64) != 0, "different seeds -> different outputs");

    aes_ctx_free(&c128); aes_ctx_free(&c256);
    printf(fails ? "\n%d FAILS\n" : "\nall tests passed\n", fails);
    return fails != 0;
}