#include "aes.h"
#include <string.h>
#include <openssl/crypto.h>

static const EVP_CIPHER *pick(size_t key_len)
{
    if (key_len == 16) return EVP_aes_128_ecb();
    if (key_len == 32) return EVP_aes_256_ecb();
    return NULL;
}

int aes_ctx_init(aes_ctx_t *c, const uint8_t *key, size_t key_len)
{
    const EVP_CIPHER *ci = pick(key_len);
    if (!c || !key || !ci) return 0;
    memset(c, 0, sizeof *c);
    c->key_len = key_len;
    c->enc = EVP_CIPHER_CTX_new();
    c->dec = EVP_CIPHER_CTX_new();
    if (!c->enc || !c->dec) goto err;
    if (!EVP_EncryptInit_ex(c->enc, ci, NULL, key, NULL)) goto err;
    if (!EVP_DecryptInit_ex(c->dec, ci, NULL, key, NULL)) goto err;
    EVP_CIPHER_CTX_set_padding(c->enc, 0);   /* essential: without PKCS#7 */
    EVP_CIPHER_CTX_set_padding(c->dec, 0);
    return 1;
err:
    aes_ctx_free(c);
    return 0;
}

void aes_ctx_free(aes_ctx_t *c)
{
    if (!c) return;
    EVP_CIPHER_CTX_free(c->enc);   /* EVP resets the key schedule when freeing */
    EVP_CIPHER_CTX_free(c->dec);
    c->enc = c->dec = NULL;
    c->key_len = 0;
}

int aes_encrypt_blocks(const aes_ctx_t *c, const uint8_t *in, uint8_t *out, size_t nblocks)
{
    int outl = 0;
    size_t n = nblocks * AES_BLOCK_SIZE;
    if (n == 0) return 1;
    if (n > (size_t)INT32_MAX) return 0;
    if (!EVP_EncryptUpdate(c->enc, out, &outl, in, (int)n)) return 0;
    return (size_t)outl == n;
}

int aes_decrypt_blocks(const aes_ctx_t *c, const uint8_t *in, uint8_t *out, size_t nblocks)
{
    int outl = 0;
    size_t n = nblocks * AES_BLOCK_SIZE;
    if (n == 0) return 1;
    if (n > (size_t)INT32_MAX) return 0;
    if (!EVP_DecryptUpdate(c->dec, out, &outl, in, (int)n)) return 0;
    return (size_t)outl == n;
}

int aes_derive_block(const aes_ctx_t *c, int which, uint8_t out[16])
{
    uint8_t blk[16] = {0};
    if (which == 1) blk[0] = 1;
    return aes_encrypt_block(c, blk, out);
}