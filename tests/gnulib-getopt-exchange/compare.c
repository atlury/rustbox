/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "getopt_int.h"
#include "canonical-exchange.inc"

extern void rustbox_exchange(char **, struct _getopt_data *);
enum { SLOTS = 33 };
static char payload[SLOTS];
static unsigned rotations, idle;

static void compare(int bias, int first, int middle, int end, int pattern)
{
    char *original[SLOTS], *c[SLOTS], *rust[SLOTS];
    for (int i = 0; i < SLOTS; ++i) {
        original[i] = pattern == 0 ? &payload[i] : (i % 5 == 0 ? NULL : &payload[i % 3]);
    }
    memcpy(c, original, sizeof(c));
    memcpy(rust, original, sizeof(rust));
    struct _getopt_data d, state;
    memset(&d, 0, sizeof(d));
    d.__first_nonopt = first;
    d.__last_nonopt = middle;
    d.optind = end;
    d.opterr = 3;
    d.optopt = 121;
    d.optarg = &payload[5];
    d.__initialized = 1;
    d.__nextchar = &payload[8];
    d.__ordering = PERMUTE;
    memcpy(&state, &d, sizeof(d));
    bool move = first < middle && middle < end;
    /* Inactive ranges ignore argv. A negative index in an active range
       points into the same array via the intentionally interior base. */
    exchange(move ? c + bias : NULL, &d);
    rustbox_exchange(move ? rust + bias : NULL, &state);
    if (memcmp(&state, &d, sizeof(d)) != 0
            || state.__first_nonopt != first + (end - middle) || state.__last_nonopt != end || state.optind != end)
        abort();
    for (int i = 0; i < SLOTS; ++i) {
        int src = i;
        if (move && i >= first + bias && i < end + bias)
            src = first + bias + (i - first - bias + middle - first) % (end - first);
        if (c[i] != rust[i] || rust[i] != original[src]) abort();
    }
    if (move) ++rotations; else ++idle;
}

int main(void)
{
    for (int pattern = 0; pattern <= 1; ++pattern)
        for (int bias = 0; bias <= 3; bias += 3)
            for (int a = 0; a <= SLOTS; ++a)
                for (int b = 0; b <= SLOTS; ++b)
                    for (int c = 0; c <= SLOTS; ++c)
                        compare(bias, a-bias, b-bias, c-bias, pattern);
    printf("%u %u\n", rotations, idle);
}
