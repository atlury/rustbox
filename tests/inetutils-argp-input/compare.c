/* SPDX-License-Identifier: LGPL-3.0-or-later */
#include <config.h>
#include "argp-parse.c"
#include <assert.h>
#include <stdio.h>

extern void *rustbox_argp_input(const struct argp *, const struct argp_state *);
extern void rustbox_dimensions(size_t *);

int main(void) {
    size_t dims[5], checks = 0;
    rustbox_dimensions(dims);
    assert(dims[0] == sizeof(struct group));
    assert(dims[1] == offsetof(struct group, argp) && dims[2] == offsetof(struct group, input));
    assert(dims[3] == offsetof(struct parser, groups) && dims[4] == offsetof(struct argp_state, pstate));
    struct argp keys[8] = {0};
    struct group groups[16] = {0};
    struct parser parser = {0};
    struct argp_state state = {.pstate = &parser};
    assert(!__argp_input(0, NULL) && !rustbox_argp_input(0, NULL));
    assert(!__argp_input(0, &state) && !rustbox_argp_input(0, &state));
    for (unsigned profile = 0; profile < 64; profile++) {
        for (unsigned i = 0; i < 16; i++) {
            unsigned k = (profile + 3*i) % (1 + profile%7);
            groups[i].argp = i%6 ? &keys[k] : NULL;
            groups[i].input = (profile+i)%5 ? &groups[(profile+i)%16] : NULL;
        }
        for (unsigned a = 0; a <= 16; a++) {
            for (unsigned b = 0; b <= 16; b++) {
                parser.groups = groups+a;
                parser.egroup = groups+b;
                for (unsigned k = 0; k <= 8; k++) {
                    const struct argp *key = k < 8 ? &keys[k] : NULL;
                    void *expected = NULL;
                    for (unsigned i = a; i < b; i++)
                        if (groups[i].argp == key) { expected = groups[i].input; break; }
                    assert(__argp_input(key, &state) == expected);
                    assert(rustbox_argp_input(key, &state) == expected);
                    checks++;
                }
            }
        }
    }
    printf("%zu\n", checks+2);
    return 0;
}
