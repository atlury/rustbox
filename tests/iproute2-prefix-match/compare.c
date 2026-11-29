/* SPDX-License-Identifier: GPL-2.0-only */
#include <stdio.h>
#include <string.h>
#include <stddef.h>
#include "utils.h"

extern int rust_prefix_match(const inet_prefix *, const inet_prefix *, int);
_Static_assert(offsetof(inet_prefix, data) == 8 && sizeof(((inet_prefix *)0)->data) == 256,
               "unexpected inet_prefix layout");

static unsigned int cases;
static void compare(const inet_prefix *a, const inet_prefix *b, int bits)
{
    int expected = inet_addr_match(a, b, bits);
    int actual = rust_prefix_match(a, b, bits);
    if (actual != expected) {
        fprintf(stderr, "%d bits: expected %d, received %d\n", bits, expected, actual);
        exit(1);
    }
    cases++;
}

int main(void)
{
    inet_prefix a = {0};
    unsigned char *bytes = (unsigned char *)a.data;
    for (size_t i = 0; i < sizeof(a.data); i++)
        bytes[i] = (unsigned char)(17 + i * 131);
    inet_prefix b = a;
    unsigned char *other = (unsigned char *)b.data;
    b.family = 1;
    for (int bits = 0; bits <= 2048; bits++) {
        compare(&a, &a, bits);
        compare(&a, &b, bits);
        int boundary = bits / 32 * 32;
        const int flips[] = {0, 7, 8, 31, 32, boundary - 1, boundary,
                             bits - 1, bits, bits + 1, 2047};
        for (size_t i = 0; i < sizeof(flips) / sizeof(flips[0]); i++) {
            int bit = flips[i];
            if (bit < 0 || bit >= 2048)
                continue;
            unsigned char mask = 0x80u >> (bit % 8);
            other[bit / 8] ^= mask;
            compare(&a, &b, bits);
            other[bit / 8] ^= mask;
        }
    }
    printf("%u\n", cases);
}
