// SPDX-License-Identifier: LGPL-3.0-or-later
#include "argp-help.c"
#include <stdint.h>

extern char rustbox_first_short(const struct hol_entry *);
extern const char *rustbox_first_long(const struct hol_entry *);
extern void rustbox_usage(struct hol *, argp_fmtstream_t);
int fixture_is_short(const struct argp_option *o) { return oshort(o); }
int fixture_short(const struct argp_option *o, const struct argp_option *r,
                  const char *d, void *s) { return usage_argful_short_opt(o, r, d, s); }
int fixture_long(const struct argp_option *o, const struct argp_option *r,
                 const char *d, void *s) { return usage_long_opt(o, r, d, s); }
ssize_t fixture_printf(argp_fmtstream_t stream, const char *format, ...) {
    va_list args;
    va_start(args, format);
    const char *s = va_arg(args, const char *);
    va_end(args);
    return __argp_fmtstream_printf(stream, format, s);
}

struct buffer_state {
    char *content;
    size_t used, offset;
    ssize_t column;
};
static char *render(struct hol *h, int rust, unsigned width, size_t *length, struct buffer_state *state) {
    char *text = NULL;
    FILE *mem = open_memstream(&text, length);
    if (!mem) abort();
    argp_fmtstream_t stream = __argp_make_fmtstream(mem, 0, width, 3);
    if (!stream) abort();
    // The canonical formatter probes spare buffer bytes at exact-width word
    // boundaries. Give both instances identical initial storage and compare
    // the logical buffer independently before asking the formatter to wrap.
    memset(stream->buf, 0, stream->end - stream->buf);
    if (rust) rustbox_usage(h, stream);
    else hol_usage(h, stream);
    state->used = stream->p - stream->buf;
    state->offset = stream->point_offs;
    state->column = stream->point_col;
    state->content = malloc(state->used + 1);
    if (!state->content) abort();
    memcpy(state->content, stream->buf, state->used);
    __argp_fmtstream_free(stream);
    if (fclose(mem)) abort();
    return text;
}
static uint32_t rng = 937;
static uint32_t draw(void) { rng = rng * UINT32_C(1664525) + UINT32_C(1013904223); return rng >> 8; }

int main(void) {
    // Exercise empty lists, entries without options, shadowed keys, aliases
    // of hidden options, optional arguments and long-only names.
    const int keys[] = {0, -1, 1, 'a', 'b', 'c', 'z', '~', 0x80, 0xff, 0x100};
    const char *names[] = {NULL, "", "color", "colour", "long-option-name"};
    const struct argp parser = {.argp_domain = "inetutils"};
    size_t entries_checked = 0, output_bytes = 0;
    for (unsigned test = 0; test < 4096; test++) {
        struct argp_option options[5][9] = {0};
        struct hol_entry entries[5] = {0};
        char short_keys[46] = {0};
        char *end = short_keys;
        unsigned count = test % 6;
        struct hol list = {.entries = count ? entries : NULL, .num_entries = count,
                           .short_options = count ? short_keys : NULL};
        for (unsigned i = 0; i < count; i++) {
            unsigned n = draw() % 10;
            entries[i] = (struct hol_entry){.opt = n ? options[i] : NULL, .num = n,
                                            .short_options = end, .argp = &parser, .ord = i};
            for (unsigned j = 0; j < n; j++) {
                struct argp_option *o = &options[i][j];
                o->key = keys[draw() % (sizeof keys / sizeof *keys)];
                o->flags = draw() % 32;
                o->name = names[draw() % (sizeof names / sizeof *names)];
                o->arg = (draw() % 3) ? NULL : "ARG";
                if (oshort(o) && !memchr(short_keys, o->key, end - short_keys) && draw() % 3)
                    *end++ = (char)o->key;
            }
        }
        *end = 0;
        for (unsigned i = 0; i < count; i++) {
            if (hol_entry_first_short(entries+i) != rustbox_first_short(entries+i) ||
                hol_entry_first_long(entries+i) != rustbox_first_long(entries+i)) return 1;
            entries_checked++;
        }
        unsigned width = 15 + draw() % 100;
        size_t n, m;
        struct buffer_state left, right;
        char *c = render(&list, 0, width, &n, &left);
        char *r = render(&list, 1, width, &m, &right);
        if (left.used != right.used || left.offset != right.offset || left.column != right.column ||
            memcmp(left.content, right.content, left.used)) return 3;
        free(left.content);
        free(right.content);
        if (n != m || memcmp(c, r, n)) {
            fprintf(stderr, "case %u, width %u, keys %s, C %zu / Rust %zu bytes\n", test, width, short_keys, n, m);
            fwrite(c, 1, n, stderr); fputc('\n', stderr);
            fwrite(r, 1, m, stderr); fputc('\n', stderr);
            return 2;
        }
        output_bytes += n;
        free(c);
        free(r);
    }
    printf("%u %zu %zu\n", 4096u, entries_checked, output_bytes);
}
