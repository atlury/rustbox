/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include <stddef.h>

extern char *last_component(const char *);
extern size_t base_len(const char *);

char *rust_last_component(const char *name)
{
    return last_component(name);
}

size_t rust_base_len(const char *name)
{
    return base_len(name);
}
