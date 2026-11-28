// SPDX-License-Identifier: GPL-3.0-or-later
#define _GNU_SOURCE
#include <ctype.h>
#include <locale.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern void rust_bounds(const char *, size_t [4]);

static void gnu_bounds(const char *option, size_t offsets[4]) {
#include "canonical.inc"
    offsets[0] = first_word - option;
    offsets[1] = option_text - option;
    offsets[2] = anchor_len;
    offsets[3] = desc_text - option;
}

static unsigned long comparisons;

static void compare(const char *text) {
    size_t expected[4], observed[4];
    gnu_bounds(text, expected);
    rust_bounds(text, observed);
    if (memcmp(observed, expected, sizeof expected)) {
        fprintf(stderr, "option offsets disagree after %lu cases\n", comparisons);
        exit(1);
    }
    comparisons++;
}

int main(int argc, char **argv) {
    if (argc != 2 || !setlocale(LC_CTYPE, argv[1])) return 2;
    char text[64] = {0};
    const char alphabet[] = " -\t\n,=[x\v\r\200\377";
    const size_t n = sizeof alphabet - 1;
    const char *examples[] = {"", "-", "--", " --help  show help\n",
        "  --color[=WHEN]  colorize", "    -f, --force\tforce",
        " if=FILE read from input", " EXPR -a EXPR  both", "   \t\n", "á=é a -b\n",
        "-a -b --word translated text", "--help\0unread"};
    for (size_t i = 0; i < sizeof examples / sizeof examples[0]; i++) compare(examples[i]);
    for (unsigned i = 0; i < 256; i++) {
        for (unsigned j = 0; j < 256; j++) {
            char input[] = {' ', 'x', (char)i, (char)j, '-', 'x', ' ', 'a', '-', '\0'};
            compare(input);
        }
    }
    for (size_t count = 0; count < n*n*n*n; count++) {
        size_t value = count;
        for (size_t at = 0; at < 4; at++) {
            text[at] = alphabet[value % n];
            value /= n;
        }
        compare(text);
    }
    uint32_t state = 0x2a55005;
    for (unsigned i = 0; i < 4096; i++) {
        size_t len = i % (sizeof text);
        for (size_t at = 0; at < len; at++) {
            state = state * UINT32_C(1664525) + UINT32_C(1013904223);
            text[at] = alphabet[(state >> 20) % n];
        }
        text[len] = 0;
        compare(text);
    }
    printf("%lu\n", comparisons);
    return 0;
}
