/* SPDX-License-Identifier: LGPL-2.1-or-later */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>

#include "canonical.inc"
extern int candidate(const struct argp_option *opt);

static unsigned observations;
static void compare(const struct argp_option *opt) {
    errno = EDOM;
    int reference = canonical(opt);
    int saved = errno;
    errno = EDOM;
    if (candidate(opt) != reference || errno != saved)
        abort();
    ++observations;
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; ++i) {
        locale_t loc = newlocale(LC_CTYPE_MASK, argv[i], (locale_t)0);
        if (!loc) return 2;
        locale_t prior = uselocale(loc);
        if (!prior) return 3;
        for (int flags = 0; flags < 32; ++flags) {
            struct argp_option opt;
            opt.flags = flags;
            if (flags & OPTION_DOC) compare(&opt);
            for (int key = -256; key <= 511; ++key) {
                opt.key = key;
                compare(&opt);
            }
            opt.key = INT_MIN;
            compare(&opt);
            opt.key = INT_MAX;
            compare(&opt);
        }
        if (!uselocale(prior)) return 4;
        freelocale(loc);
    }
    printf("%u\n", observations);
}
