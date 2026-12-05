#ifndef FF1_EXT_H
#define FF1_EXT_H

/* This header links the project with clang-fpe (https://github.com/mysto/clang-fpe) */

#include <stddef.h>
#include "fpe.h"

void FF1_encrypt(const unsigned int *plaintext, unsigned int *ciphertext, FPE_KEY *key, const unsigned char *tweak, size_t txtlen, size_t tweaklen);

void FF1_decrypt(const unsigned int *ciphertext, unsigned int *plaintext, FPE_KEY *key, const unsigned char *tweak, size_t txtlen, size_t tweaklen);

#endif