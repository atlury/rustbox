#ifdef GNU_OBSTACK
# include <config.h>
#endif
#include <obstack.h>
#include <stdlib.h>
static unsigned chunks;
static void *allocate_chunk(size_t bytes) {
    if (!chunks) return NULL;
    --chunks;
    return malloc(bytes);
}
static __attribute__((noreturn)) void callback_first(void) { _Exit(47); }
static __attribute__((noreturn)) void callback_growth(void) { _Exit(73); }
#ifdef GNU_OBSTACK
void exercise_gnu(int growth)
#else
void exercise_libc(int growth)
#endif
{
    struct obstack stack;
    chunks = growth != 0;
    obstack_alloc_failed_handler = growth ? callback_growth : callback_first;
    obstack_specify_allocation(&stack, 128, 0, allocate_chunk, free);
    obstack_blank(&stack, 16384);
    _Exit(99);
}
