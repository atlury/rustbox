/* SPDX-License-Identifier: GPL-2.0-only */
#include <limits.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <valgrind/memcheck.h>
#include "utils.h"

_Static_assert(offsetof(inet_prefix, data) == 8 && sizeof(((inet_prefix *)0)->data) == 256,
               "unexpected inet_prefix layout");

static unsigned int cases;

static void check(const inet_prefix *a, const inet_prefix *b, int bits, int expected)
{
    int result = inet_addr_match(a, b, bits);
    if (result != expected) {
        fprintf(stderr, "%d bits: expected %d, received %d\n", bits, expected, result);
        exit(1);
    }
    cases++;
}

int main(void)
{
    if (!RUNNING_ON_VALGRIND)
        return 77;
    inet_prefix a = {0}, b = {0};
    unsigned char *left = (unsigned char *)a.data;
    unsigned char *right = (unsigned char *)b.data;
    for (int bits = 0; bits <= (int)(8 * sizeof(a.data)); bits++) {
        size_t bytes = (bits + 7) / 8;
        VALGRIND_MAKE_MEM_NOACCESS(&a, sizeof(a));
        VALGRIND_MAKE_MEM_NOACCESS(&b, sizeof(b));
        VALGRIND_MAKE_MEM_DEFINED(left, bytes);
        VALGRIND_MAKE_MEM_DEFINED(right, bytes);
        check(&a, &b, bits, 0);
        if (bits) {
            right[bytes - 1] = 0x80u >> ((bits - 1) % 8);
            check(&a, &b, bits, bits % 32 ? 1 : -1);
            right[bytes - 1] = 0;
        }
        if (bits % 8) {
            right[bytes - 1] = 1; /* Only an unselected bit differs. */
            check(&a, &b, bits, 0);
            right[bytes - 1] = 0;
        }
        VALGRIND_MAKE_MEM_DEFINED(&a, sizeof(a));
        VALGRIND_MAKE_MEM_DEFINED(&b, sizeof(b));
    }
    check(NULL, NULL, INT_MIN, -1);
    check(NULL, NULL, -1, -1);
    check(NULL, NULL, 0, 0);
    check(NULL, NULL, 2049, -1);
    check(NULL, NULL, INT_MAX, -1);
    printf("%u\n", cases);
}
