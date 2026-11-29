#include <stdlib.h>
extern void exercise_gnu(int);
extern void exercise_libc(int);
volatile int exit_failure = EXIT_FAILURE;
int main(int argc, char **argv) {
    if (argc != 3) return 2;
    if (argv[1][0] == 'g') exercise_gnu(atoi(argv[2]));
    else exercise_libc(atoi(argv[2]));
    return 3;
}
