#include "hctr2fp.h"
#include "base_r.h"
#include "fpxctr.h"
#include <openssl/crypto.h>
#include <string.h>

const char *hctr2fp_strerror(hctr2fp_status s)
{
    switch (s) {
    case HCTR2FP_OK:           return "ok";
    case HCTR2FP_ERR_PARAM:    return "invalid parameter";
    case HCTR2FP_ERR_TOO_SHORT:return "message shorter than k0 digits";
    case HCTR2FP_ERR_DIGIT:    return "digit >= radix";
    case HCTR2FP_ERR_OVERFLOW: return "first block >= 2^128 (out of domain)";
    case HCTR2FP_ERR_AES:      return "AES operation failed";
    }
    return "undefined error code";
}

hctr2fp_status hctr2fp_init(hctr2fp_t *h, const uint8_t *key, size_t key_len, unsigned r)
{
    if (!h || !key || r < 2 || r > 256) return HCTR2FP_ERR_PARAM;
    if (!aes_ctx_init(&h->aes, key, key_len)) return HCTR2FP_ERR_PARAM;
 
    uint8_t H[16];
    if (!aes_derive_block(&h->aes, 0, H) || !aes_derive_block(&h->aes, 1, h->L)) {
        aes_ctx_free(&h->aes);
        return HCTR2FP_ERR_AES;
    }
    polyval_init(&h->polyval, H);
    OPENSSL_cleanse(H, sizeof H);
    h->r  = r;
    h->k0 = base_r_k0(r);
    return HCTR2FP_OK;
}

void hctr2fp_free(hctr2fp_t *h)
{
    if (!h) return;
    aes_ctx_free(&h->aes);
    OPENSSL_cleanse(h, sizeof *h);
}

static void xor16(uint8_t *a, const uint8_t *b)
{
    for (int i = 0; i < 16; i++) a[i] ^= b[i];
}

static void absorb_tail(polyval_t *p, const uint8_t *tail, size_t len, uint8_t hh[16])
{
    size_t full = len / 16, rem = len % 16;
    polyval_update(p, tail, full);
    if (rem) {
        uint8_t last[16] = {0};
        memcpy(last, tail + 16 * full, rem);
        last[rem] = 0x01;
        polyval_update(p, last, 1);
    }
    polyval_final(p, hh);
}

static hctr2fp_status hctr2fp_run(const hctr2fp_t *h, uint8_t *dst, const uint8_t *src, size_t len, const uint8_t *tweak, size_t tweak_len, fp_mode_t dir)
{
    if (!h || !dst || !src || (tweak_len && !tweak)) return HCTR2FP_ERR_PARAM;
    
    const unsigned r = h->r;
    const size_t k0 = h->k0;
    
    if (len < k0) return HCTR2FP_ERR_TOO_SHORT;
    
    for (size_t i = 0; i < len; i++)
        if (src[i] >= r) return HCTR2FP_ERR_DIGIT;
 
    /* first block -> 128 bit integer */
    u128 first;
    if (!base_r_dec(src, k0, r, &first)) return HCTR2FP_ERR_OVERFLOW;
 
    const uint8_t *tail = src + k0;
    const size_t tail_len = len - k0;
    uint8_t *out_tail = dst + k0;
 
    /* prelude L0 = 16*|T| + p (128 bits little-endian), p = 2 if |tail| % 16 == 0, else 3.
     * polyval single flow: L0 || pad0(T) || tail. store the state after the tweak. */
    uint8_t pre[16];
    u128_to_le16((u128)tweak_len * 16 + ((tail_len % 16 == 0) ? 2 : 3), pre);
    polyval_t base = h->polyval;
    polyval_update(&base, pre, 1);
    polyval_update_zeropad(&base, tweak, tweak_len);
 
    uint8_t x[16], y[16], s[16], hh[16];
    polyval_t p;
 
    if (dir == FP_ENCRYPT) {
        /* x = MM, y = UU */
        p = base;
        
        absorb_tail(&p, tail, tail_len, hh);        /* HH_N */
        u128_to_le16(first, x);  xor16(x, hh);      /* MM = M0 ^ HH_N  */
        
        if (!aes_encrypt_block(&h->aes, x, y)) return HCTR2FP_ERR_AES;   /* UU = E(MM) */
        
        for (int i = 0; i < 16; i++) s[i] = x[i] ^ y[i] ^ h->L[i];       /* S = MM ^ UU ^ L */
        
        if (!fpxctr(&h->aes, s, tail, out_tail, tail_len, r, FP_ENCRYPT)) return HCTR2FP_ERR_AES;
        
        p = base;
        
        absorb_tail(&p, out_tail, tail_len, hh);                /* HH_V (on V)  */
        xor16(y, hh);                                           /* C0 = UU ^ HH_V  */
        base_r_enc(u128_from_le16(y), k0, r, dst);
    } else {
        /* x = UU, y = MM */
        p = base;
        
        absorb_tail(&p, tail, tail_len, hh);        /* HH_V (on V)  */
        u128_to_le16(first, x);  xor16(x, hh);      /* UU = C0 ^ HH_V  */
        
        if (!aes_decrypt_block(&h->aes, x, y)) return HCTR2FP_ERR_AES;   /* MM = E^-1(UU) */
        
        for (int i = 0; i < 16; i++) s[i] = y[i] ^ x[i] ^ h->L[i];       /* S = MM ^ UU ^ L */
        
        if (!fpxctr(&h->aes, s, tail, out_tail, tail_len, r, FP_DECRYPT)) return HCTR2FP_ERR_AES;
        
        p = base;
        
        absorb_tail(&p, out_tail, tail_len, hh);    /* HH_N (on N)  */
        xor16(y, hh);                               /* M0 = MM ^ HH_N  */
        base_r_enc(u128_from_le16(y), k0, r, dst);
    }

    return HCTR2FP_OK;
}

hctr2fp_status hctr2fp_encrypt(const hctr2fp_t *h, uint8_t *dst, const uint8_t *src, size_t len, const uint8_t *tweak, size_t tweak_len)
{
    return hctr2fp_run(h, dst, src, len, tweak, tweak_len, FP_ENCRYPT);
}
 
hctr2fp_status hctr2fp_decrypt(const hctr2fp_t *h, uint8_t *dst, const uint8_t *src, size_t len, const uint8_t *tweak, size_t tweak_len)
{
    return hctr2fp_run(h, dst, src, len, tweak, tweak_len, FP_DECRYPT);
}
