// SPDX-License-Identifier: GPL-3.0-or-later
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *node, *suffix, *url;
static unsigned calls;

static void capture(const char *fmt, const char *a, const char *b)
{
    if (calls == 1 && strcmp(fmt, "Full documentation <%s%s>\n") == 0)
        url = b;
    else if (calls == 2 && strcmp(fmt, "or available locally via: info '(coreutils) %s%s'\n") == 0) {
        node = a;
        suffix = b;
    } else {
        abort();
    }
    ++calls;
}

#define emit_bug_reporting_address() (++calls)
#define streq(a,b) (strcmp((a),(b)) == 0)
#define _(s) (s)
#define PACKAGE_URL "https://www.gnu.org/software/coreutils/"
#define printf capture
#include "canonical.inc"
#undef printf

extern const char *rustbox_node(const char *);
static unsigned checks;

static void compare(const char *program)
{
    calls = 0;
    emit_ancillary_info(program);
    const char *actual = rustbox_node(program);
    if (calls != 3 || strcmp(actual, node) || (actual == program) != (node == program)
        || strcmp(suffix, actual == program ? " invocation" : "")
        || strcmp(url, streq(program, "[") ? "test" : program))
        abort();
    ++checks;
}

int main(void)
{
    const char *keys[] = {"[", "coreutils", "sha224sum", "sha256sum", "sha384sum", "sha512sum"};
    char buf[64];
    for (size_t k = 0; k < sizeof(keys)/sizeof(*keys); ++k) {
        size_t len = strlen(keys[k]);
        compare(keys[k]);
        for (size_t i = 0; i <= len; ++i)
            for (unsigned c = 0; c <= 255; ++c) {
                memset(buf, 0, sizeof(buf));
                memcpy(buf, keys[k], len);
                buf[i] = (char)c;
                compare(buf);
            }
    }
    // Unknown names, high-bit bytes, and a terminator ahead of additional storage.
    unsigned state = 1;
    for (unsigned i = 0; i < 65536; ++i) {
        for (size_t j = 0; j < sizeof(buf)-1; ++j) {
            state = state*1664525u + 1013904223u;
            buf[j] = (char)(state >> 24);
        }
        buf[sizeof(buf)-1] = 0;
        compare(buf);
    }
    printf("%u\n", checks);
    return 0;
}
