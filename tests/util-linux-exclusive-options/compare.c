// SPDX-License-Identifier: GPL-2.0-or-later
#include <assert.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct option { const char *name; };
typedef int ul_excl_t[16];
static jmp_buf conflict;
static int seen[2], nseen;
static const char *ul_get_longopt(const struct option *opts, int value) {
    (void)opts;
    assert(nseen < 2);
    seen[nseen++] = value;
    return "known";
}
// Only the canonical diagnostic's non-returning exit is intercepted.
#define _(message) (message)
#define OPTUTILS_EXIT_CODE 1
static const char *ul_get_shortopt(char *buf, size_t size, int value) {
    (void)buf; (void)size; (void)value;
    abort();
}
static void errx(int code, const char *format, ...) {
    assert(code == 1 && format != NULL);
    longjmp(conflict, 1);
}
#include "canonical.inc"

extern int checked_exclusive(int, const ul_excl_t (*)[8], int (*)[8], int *);
static unsigned long cases;
static void compare(int c, const ul_excl_t groups[8], const int initial[8]) {
    // State survives the C helper's non-returning conflict just as it does for the Rust comparison.
    static int canonical[8];
    int rust[8], previous = 0;
    memcpy(canonical, initial, sizeof canonical);
    memcpy(rust, initial, sizeof rust);
    nseen = 0;
    volatile int failed = 0;
    if (setjmp(conflict) == 0)
        err_exclusive_options(c, NULL, groups, canonical);
    else
        failed = 1;
    int outcome = checked_exclusive(c, (const ul_excl_t (*)[8])groups, &rust, &previous);
    assert(outcome == !!failed);
    assert(nseen == (failed ? 2 : 0));
    if (failed) assert(previous == seen[0] && c == seen[1]);
    assert(memcmp(rust, canonical, sizeof rust) == 0);
    cases++;
}

static uint32_t next(uint32_t *seed) {
    *seed = *seed * UINT32_C(1664525) + UINT32_C(1013904223);
    return *seed;
}

int main(void) {
    const ul_excl_t overlapping[8] = {{1,2,4},{2,4,6},{2,8},{128,256,1024},{0}};
    int state[8];
    for (int a = 0; a <= 8; ++a)
        for (int b = 0; b <= 8; ++b)
            for (int c = -2; c <= 260; ++c) {
                for (int i = 0; i < 8; ++i) state[i] = i % 2 ? a : b;
                compare(c, overlapping, state);
            }
    uint32_t seed = UINT32_C(219803);
    for (int trial = 0; trial < 100000; ++trial) {
        ul_excl_t groups[8] = {{0}};
        for (int i = 0; i < 7; ++i) {
            int value = i + 1;
            int width = next(&seed) % 16;
            for (int j = 0; j < width; ++j) {
                value += next(&seed) % 4;
                groups[i][j] = value;
            }
        }
        for (int i = 0; i < 8; ++i)
            state[i] = next(&seed) % 5 ? 0 : (int)(next(&seed) % 128) - 32;
        int options[] = {-2147483647, -1, 0, 1, 127, 255, 1024, 2147483647, 0};
        options[8] = (int)(next(&seed) % 65);
        compare(options[trial % 9],groups,state);
    }
    printf("%lu\n", cases);
    return 0;
}
