#ifndef BASE_R_H
#define BASE_R_H

#include <stddef.h>
#include <stdint.h>

/* gcc/clang extension */
typedef unsigned __int128 u128;

/* 2^{128} - 1 */
#define U128_MAX (~(u128)0)

/* k0(r) = smallest k such that r^k >= 2^{128} (= ceil(128 / log2 r), 5th definition).
 * calculated only with integer values, without log2() in floating point.
 * returns 0 if r is not in [2, 256]
 */
size_t base_r_k0 (unsigned r);

/* 6th definition: k digits in base r, little-endian (digits[0] is least significant) -> integer.
 * returns 1 on success, 0 if any digit >= r or if value >= 2^{128} (input is out of D(r, 1) range, of 7th definition).
 */
int base_r_dec(const uint8_t *digits, size_t k, unsigned r, u128 *out);

/* integer -> exaclty k digits in base r, little-endian (digits[0] is least significant).
 * returns 1 on success, 0 if v >= r^k.
*/
int base_r_enc(u128 v, size_t k, unsigned r, uint8_t *digits);

/* 128-bit integer <-> 16-byte little-endian buffer. */
void u128_to_le16(u128 v, uint8_t out[16]);
u128 u128_from_le16(const uint8_t in[16]);

#endif