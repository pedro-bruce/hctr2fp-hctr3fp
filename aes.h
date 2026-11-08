#ifndef AES_CTX_H
#define AES_CTX_H

#include <stddef.h>
#include <stdint.h>
#include <openssl/evp.h>

#define AES_BLOCK_SIZE 16

/* uses OpenSSL EVP interface to AES-128 and AES-256 in ECB mode, without padding. 
 * operate in one block of 16 bytes with ECB mode is equivalent to the E_K permutation of the paper */
typedef struct {
    EVP_CIPHER_CTX *enc;    // context for E_K
    EVP_CIPHER_CTX *dec;    // context for E_K^{-1}
    size_t key_len;         // 16 (AES-128) or 32 (AES-256)
} aes_ctx_t;

/* returns 1 on success, 0 on failure. key_len must be 16 (AES-128) or 32 (AES-256) */
int aes_ctx_init(aes_ctx_t *c, const uint8_t *key, size_t key_len);

/* frees the resources allocated for the context */
void aes_ctx_free(aes_ctx_t *c);

/* E_K on nblocks contiguous blocks, returns 1 on success, 0 on failure.
 * process multiple blocks at once amortizes the overhead of the EVP interface:
 * must use it to generate fpXCTR/fpELK keystream */
int aes_encrypt_blocks(const aes_ctx_t *c, const uint8_t *in, uint8_t *out, size_t nblocks);
int aes_decrypt_blocks(const aes_ctx_t *c, const uint8_t *in, uint8_t *out, size_t nblocks);

static inline int aes_encrypt_block(const aes_ctx_t *c, const uint8_t in[16], uint8_t out[16])
{ return aes_encrypt_blocks(c, in, out, 1); }
static inline int aes_decrypt_block(const aes_ctx_t *c, const uint8_t in[16], uint8_t out[16])
{ return aes_decrypt_blocks(c, in, out, 1); }

/* paper's subkeys derivation:
 * which = 0: E_K(0^128)
 * which = 1: E_K(0^127 || 1) (block with byte[0] = 1, little-endian convention)
*/
int aes_derive_block(const aes_ctx_t *c, int which, uint8_t out[16]);

#endif
