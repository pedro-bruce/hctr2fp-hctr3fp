
#include "hctr3fp.h"
#include "base_r.h"
#include "fpelk.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <string.h>
 
const char *hctr3fp_strerror(hctr3fp_status s)
{
    switch (s) {
    case HCTR3FP_OK:            return "ok";
    case HCTR3FP_ERR_PARAM:     return "invalid parameter";
    case HCTR3FP_ERR_TOO_SHORT: return "message shorter than k0 digits";
    case HCTR3FP_ERR_DIGIT:     return "digit >= radix";
    case HCTR3FP_ERR_OVERFLOW:  return "first block >= 2^128 (out of domain)";
    case HCTR3FP_ERR_AES:       return "AES operation failed";
    case HCTR3FP_ERR_HASH:      return "SHA-256 operation failed";
    }
    return "undefined error code";
}

/* key derivation:
 * ke_bytes = E_K(0^128)
 * AES-128: K'e = ke_bytes
 * AES-256: K'e = E_K(0^128) || E_K(0x01 repeated 16 times)
 * Kh = E_{K'e}(0^128)
 * L  = E_{K'e}(0^15 || 0x01)          <- "1" is in byte 15 (differently from HCTR2-FP)
 * master key K is used directly in central block. */
hctr3fp_status hctr3fp_init(hctr3fp_t *h, const uint8_t *key, size_t key_len, unsigned r)
{
    if (!h || !key || r < 2 || r > 256) return HCTR3FP_ERR_PARAM;
    if (!aes_ctx_init(&h->aes_k, key, key_len)) return HCTR3FP_ERR_PARAM;
 
    uint8_t zero[16] = {0}, ones[16], ke_key[32], kh[16], lblk[16] = {0};
    memset(ones, 0x01, 16);
    lblk[15] = 0x01;
 
    int ok = aes_encrypt_block(&h->aes_k, zero, ke_key);                    /* E_K(0^128) */
    if (ok && key_len == 32) ok = aes_encrypt_block(&h->aes_k, ones, ke_key + 16);
    if (ok) ok = aes_ctx_init(&h->aes_e, ke_key, key_len);
    
    if (!ok)
    {
        aes_ctx_free(&h->aes_k);
        OPENSSL_cleanse(ke_key, sizeof ke_key);
        return HCTR3FP_ERR_AES;
    }

    OPENSSL_cleanse(ke_key, sizeof ke_key);
 
    if (!aes_encrypt_block(&h->aes_e, zero, kh) || !aes_encrypt_block(&h->aes_e, lblk, h->L))
    {
        aes_ctx_free(&h->aes_k); aes_ctx_free(&h->aes_e);
        return HCTR3FP_ERR_AES;
    }

    polyval_init(&h->poly, kh);
    OPENSSL_cleanse(kh, sizeof kh);
    h->r  = r;
    h->k0 = base_r_k0(r);
    return HCTR3FP_OK;
}
 
void hctr3fp_free(hctr3fp_t *h)
{
    if (!h) return;
    aes_ctx_free(&h->aes_k);
    aes_ctx_free(&h->aes_e);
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
    if (rem)
    {
        uint8_t last[16] = {0};
        memcpy(last, tail + 16 * full, rem);
        last[rem] = 0x01;
        polyval_update(p, last, 1);
    }
    polyval_final(p, hh);
}

static hctr3fp_status hctr3fp_run(const hctr3fp_t *h, uint8_t *dst, const uint8_t *src, size_t len, const uint8_t *tweak, size_t tweak_len, fp_mode_t dir)
{
    if (!h || !dst || !src || (tweak_len && !tweak)) return HCTR3FP_ERR_PARAM;
    
    const unsigned r = h->r;
    const size_t k0 = h->k0;
    
    if (len < k0) return HCTR3FP_ERR_TOO_SHORT;
    
    for (size_t i = 0; i < len; i++)
        if (src[i] >= r) return HCTR3FP_ERR_DIGIT;
 
    u128 first;
    if (!base_r_dec(src, k0, r, &first)) return HCTR3FP_ERR_OVERFLOW;
 
    const uint8_t *tail = src + k0;
    const size_t tail_len = len - k0;
    uint8_t *out_tail = dst + k0;
 
    /* t = SHA-256(tweak), first 16 bytes */
    uint8_t md[EVP_MAX_MD_SIZE], t[16];
    unsigned mdlen = 0;
    static const uint8_t empty = 0;
    if (!EVP_Digest(tweak ? tweak : &empty, tweak_len, md, &mdlen, EVP_sha256(), NULL) || mdlen < 16)
        return HCTR3FP_ERR_HASH;
    memcpy(t, md, 16);
 
    /* polyval single flow: L0 || t || tail.
     * L0 = 16*|T| + p, with |T| = ORIGINAL TWEAK SIZE (not hash). */
    uint8_t pre[16];
    u128_to_le16((u128)tweak_len * 16 + ((tail_len % 16 == 0) ? 2 : 3), pre);
    polyval_t base = h->poly;
    polyval_update(&base, pre, 1);
    polyval_update(&base, t, 1);
 
    uint8_t x[16], y[16], s[16], hh[16];
    polyval_t p;
 
    if (dir == FP_ENCRYPT) {
        p = base;
        absorb_tail(&p, tail, tail_len, hh);
        u128_to_le16(first, x);  xor16(x, hh);                              /* MM */
        
        if (!aes_encrypt_block(&h->aes_k, x, y)) return HCTR3FP_ERR_AES;    /* UU = E_K(MM) */
        
        for (int i = 0; i < 16; i++)
            s[i] = x[i] ^ y[i] ^ h->L[i];
        
        if (!fpelk(&h->aes_e, s, tail, out_tail, tail_len, r, FP_ENCRYPT)) return HCTR3FP_ERR_AES;
        
        p = base;
        absorb_tail(&p, out_tail, tail_len, hh);
        xor16(y, hh);
        base_r_enc(u128_from_le16(y), k0, r, dst);
    } else {
        p = base;
        absorb_tail(&p, tail, tail_len, hh);
        
        u128_to_le16(first, x);  xor16(x, hh);                              /* UU */
        
        if (!aes_decrypt_block(&h->aes_k, x, y)) return HCTR3FP_ERR_AES;    /* MM = E_K^-1(UU) */
        
        for (int i = 0; i < 16; i++)
            s[i] = y[i] ^ x[i] ^ h->L[i];
        
        if (!fpelk(&h->aes_e, s, tail, out_tail, tail_len, r, FP_DECRYPT)) return HCTR3FP_ERR_AES;
        
        p = base; 
        absorb_tail(&p, out_tail, tail_len, hh);
        xor16(y, hh);
        base_r_enc(u128_from_le16(y), k0, r, dst);
    }

    return HCTR3FP_OK;
}
 
hctr3fp_status hctr3fp_encrypt(const hctr3fp_t *h, uint8_t *dst, const uint8_t *src, size_t len, const uint8_t *tweak, size_t tweak_len)
{
    return hctr3fp_run(h, dst, src, len, tweak, tweak_len, FP_ENCRYPT);
}
 
hctr3fp_status hctr3fp_decrypt(const hctr3fp_t *h, uint8_t *dst, const uint8_t *src, size_t len, const uint8_t *tweak, size_t tweak_len)
{
    return hctr3fp_run(h, dst, src, len, tweak, tweak_len, FP_DECRYPT);
}