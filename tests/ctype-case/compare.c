/* SPDX-License-Identifier: 0BSD */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <locale.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

extern int rust_lower(int value);
extern int rust_upper(int value);
enum { lanes = 4 };
static locale_t *locales;
static unsigned locale_count;
static pthread_barrier_t ready;
struct lane { unsigned id, tested, changed_extended; };

static void compare(struct lane *lane, int c, int upper) {
    const int *map = upper ? *__ctype_toupper_loc() : *__ctype_tolower_loc();
    int expected = c >= -128 && c <= 255 ? map[c] : c;
    int err = EDOM + (int)lane->id;
    errno = err;
    int actual = upper ? rust_upper(c) : rust_lower(c);
    if (actual != expected || errno != err) abort();
    if (c >= 128 && c <= 255 && actual != c) ++lane->changed_extended;
    ++lane->tested;
}

static void *exercise(void *arg) {
    struct lane *lane = arg;
    locale_t previous = uselocale((locale_t)0);
    if (!previous) abort();
    for (unsigned i = 0; i < locale_count; ++i) {
        if (!uselocale(locales[(i + lane->id) % locale_count])) abort();
        int status = pthread_barrier_wait(&ready);
        if (status && status != PTHREAD_BARRIER_SERIAL_THREAD) abort();
        for (int upper = 0; upper <= 1; ++upper) {
            for (int c = -512; c <= 767; ++c) compare(lane, c, upper);
            compare(lane, INT_MIN, upper);
            compare(lane, INT_MAX, upper);
        }
    }
    if (!uselocale(previous)) abort();
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    locale_count = (unsigned)argc - 1;
    locales = calloc(locale_count, sizeof *locales);
    if (!locales) return 3;
    for (unsigned i = 0; i < locale_count; ++i)
        if (!(locales[i] = newlocale(LC_CTYPE_MASK, argv[i+1], (locale_t)0))) return 4;
    if (pthread_barrier_init(&ready, NULL, lanes)) return 5;
    pthread_t threads[lanes];
    struct lane state[lanes] = {0};
    for (unsigned i = 0; i < lanes; ++i) {
        state[i].id = i;
        if (pthread_create(&threads[i], NULL, exercise, &state[i])) abort();
    }
    for (unsigned i = 0; i < lanes; ++i) {
        if (pthread_join(threads[i], NULL)) abort();
        if (state[i].tested != locale_count * 2 * 1282 || !state[i].changed_extended) abort();
        printf("%u %u\n", state[i].tested, state[i].changed_extended);
    }
    if (pthread_barrier_destroy(&ready)) abort();
    for (unsigned i = 0; i < locale_count; ++i) freelocale(locales[i]);
    free(locales);
    return 0;
}
