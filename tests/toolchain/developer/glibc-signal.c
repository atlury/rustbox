/* Exercise the freshly built internal implementation, including handler return. */
#include <signal.h>

extern int __libc_sigaction(int, const struct sigaction *, struct sigaction *);
static volatile sig_atomic_t seen;

static void record(int signo) { seen = signo; }

int main(void) {
    struct sigaction action = { .sa_handler = record }, old, current;
    if (sigemptyset(&action.sa_mask) || __libc_sigaction(SIGUSR1, &action, &old))
        return 1;
    if (__libc_sigaction(SIGUSR1, 0, &current) || current.sa_handler != record)
        return 2;
    if (raise(SIGUSR1) || seen != SIGUSR1)
        return 3;
    return __libc_sigaction(SIGUSR1, &old, 0) != 0;
}
