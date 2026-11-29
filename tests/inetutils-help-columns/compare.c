/* SPDX-License-Identifier: LGPL-3.0-or-later */
#include <argp.h>
#include <limits.h>
#include <libintl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void record_failure(const struct argp_state *, int, int, const char *, ...);
#define __argp_failure record_failure
#include "canonical-columns.inc"
#undef __argp_failure

/* Give Rust access to the very same table as the C function. */
extern const struct uparam_name upstream_table[9] __attribute__((alias("uparam_names")));
struct uparams rustbox_params;
extern void rustbox_validate(const struct argp_state *, const struct uparams *);
static const char *failed;
static const struct argp_state *expected_state;
static unsigned invalid, valid;

void record_failure(const struct argp_state *state, int status, int err, const char *msg, ...)
{
    if (state != expected_state || status || err || failed ||
        strcmp(msg, "ARGP_HELP_FMT: %s value is less than or equal to %s")) abort();
    va_list ap;
    va_start(ap, msg);
    if (strcmp(va_arg(ap, const char *), "rmargin")) abort();
    failed = va_arg(ap, const char *);
    va_end(ap);
}

static void check(struct uparams input, const struct argp_state *state)
{
    struct uparams initial = {89,23,47,31,33,43,81,-102,97,-19};
    expected_state = state;
    uparams = rustbox_params = initial;
    failed = NULL;
    validate_uparams(state, &input);
    const char *expected = failed;
    failed = NULL;
    rustbox_validate(state, &input);
    if (failed != expected || memcmp(&uparams, &rustbox_params, sizeof(uparams))) abort();
    if (failed) {
        if (memcmp(&rustbox_params, &initial, sizeof(initial))) abort();
        ++invalid;
    } else {
        input.valid = 1;
        if (memcmp(&input, &rustbox_params, sizeof(input))) abort();
        ++valid;
    }
}

int main(void)
{
    const int margins[] = {INT_MIN, -1, 0, 1, 79, INT_MAX};
    const struct argp argp = {0};
    const struct argp_state state = {.root_argp = &argp};
    for (size_t m = 0; m < sizeof(margins)/sizeof(*margins); ++m) {
        int margin = margins[m];
        int values[] = {margin == INT_MIN ? INT_MIN : margin-1, margin, margin == INT_MAX ? INT_MAX : margin+1};
        for (int n = 0; n < 729; ++n) {
            int digits = n, cols[6];
            for (int i = 0; i < 6; ++i) { cols[i] = values[digits % 3]; digits /= 3; }
            struct uparams in = {INT_MAX, INT_MIN, cols[0], cols[1], cols[2],
                                 cols[3], cols[4], cols[5], margin, -901};
            check(in, NULL);
            check(in, &state);
        }
    }
    printf("%u %u\n", valid, invalid);
}
