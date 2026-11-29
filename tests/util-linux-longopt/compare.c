/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <assert.h>
#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "canonical.inc"

extern char const *rustbox_option_name(const struct option *, size_t, int);

int main(void)
{
    static const int codes[] = {INT_MIN, -1, 0, 1, 32, 65, 127, 255, 256, 999, INT_MAX};
    enum { ncodes = sizeof codes / sizeof *codes };
    unsigned cases = 0;
    char names[32][2];
    for (size_t i = 0; i < 32; ++i) {
        names[i][0] = i % 3 ? 'x' : '\0';
        names[i][1] = '\0';
    }
    for (size_t n = 1; n <= 32; ++n) {
        struct option *table = calloc(n, sizeof *table);
        struct option *copy = malloc(n * sizeof *copy);
        assert(table && copy);
        for (size_t sentinel = 0; sentinel < n; ++sentinel) {
            for (size_t shift = 0; shift < ncodes; ++shift) {
                int flag = 42;
                for (size_t i = 0; i < n; ++i) {
                    table[i] = (struct option){.name = i == sentinel ? NULL : names[i],
                        .has_arg = i % 3, .flag = i % 2 ? &flag : NULL, .val = codes[(i + shift) % ncodes]};
                }
                memcpy(copy, table, n * sizeof *table);
                for (size_t c = 0; c < ncodes; ++c) {
                    errno = EBUSY;
                    const char *expected = ul_get_longopt(table, codes[c]);
                    assert(rustbox_option_name(table, n, codes[c]) == expected);
                    assert(errno == EBUSY && flag == 42);
                    ++cases;
                }
                assert(memcmp(copy, table, n * sizeof *table) == 0);
            }
        }
        free(copy);
        free(table);
    }
    printf("%u\n", cases);
    return 0;
}
