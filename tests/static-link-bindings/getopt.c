#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
/* The application has private definitions of these names. Calls through the
   public libc APIs must use libc's own internal helpers. */
static void unexpected(void) { _Exit(93); }
void _getopt_internal(void) { unexpected(); }
void _getopt_internal_r(void) { unexpected(); }
void _getopt_long_r(void) { unexpected(); }
void _getopt_long_only_r(void) { unexpected(); }
int main(int argc, char **argv)
{
    static const struct option opts[] = {{"output", required_argument, NULL, 'o'},
        {"verbose", no_argument, NULL, 'v'}, {"optional", optional_argument, NULL, 'p'},
        {"version", no_argument, NULL, 0}, {0, 0, 0, 0}};
    if (argc < 3) return 2;
    int mode = atoi(argv[1]);
    const char *shorts = argv[2];
    argv += 2; argc -= 2;
    for (int round = 0; round < 2; round++) {
        optind = 0; opterr = 0;
        for (;;) {
            int idx = -1;
            int arg = mode == 0 ? getopt(argc, argv, shorts) :
                mode == 1 ? getopt_long(argc, argv, shorts, opts, &idx) :
                            getopt_long_only(argc, argv, shorts, opts, &idx);
            printf("%d %d %d %d %d %s\n", round, arg, idx, optind, optopt, optarg ? optarg : "");
            if (arg == -1) break;
        }
        for (int i = 1; i < argc; i++) printf("%d %s\n", i, argv[i]);
    }
}
