// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::vec::Vec;

pub fn render_flex_help(prog_name: &[u8], backing_name: &[u8], outfile_path: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3200);
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(prog_name);
    out.extend_from_slice(
        concat!(
            " [OPTIONS] [FILE]...\n",
            "Generates programs that perform pattern-matching on text.\n\n",
            "Table Compression:\n",
            "  -Ca, --align      trade off larger tables for better memory alignment\n",
            "  -Ce, --ecs        construct equivalence classes\n",
            "  -Cf               do not compress tables; use -f representation\n",
            "  -CF               do not compress tables; use -F representation\n",
            "  -Cm, --meta-ecs   construct meta-equivalence classes\n",
            "  -Cr, --read       use read() instead of stdio for scanner input\n",
            "  -f, --full        generate fast, large scanner. Same as -Cfr\n",
            "  -F, --fast        use alternate table representation. Same as -CFr\n",
            "  -Cem              default compression (same as --ecs --meta-ecs)\n\n",
            "Debugging:\n",
            "  -d, --debug             enable debug mode in scanner\n",
            "  -b, --backup            write backing-up information to "
        )
        .as_bytes(),
    );
    out.extend_from_slice(backing_name);
    out.extend_from_slice(
        concat!(
            "\n",
            "  -p, --perf-report       write performance report to stderr\n",
            "  -s, --nodefault         suppress default rule to ECHO unmatched text\n",
            "  -T, --trace             "
        )
        .as_bytes(),
    );
    out.extend_from_slice(prog_name);
    out.extend_from_slice(
        concat!(
            " should run in trace mode\n",
            "  -w, --nowarn            do not generate warnings\n",
            "  -v, --verbose           write summary of scanner statistics to stdout\n",
            "      --hex               use hexadecimal numbers instead of octal in debug outputs\n\n",
            "Files:\n",
            "  -o, --outfile=FILE      specify output filename\n",
            "  -S, --skel=FILE         specify skeleton file\n",
            "  -t, --stdout            write scanner on stdout instead of "
        )
        .as_bytes(),
    );
    out.extend_from_slice(outfile_path);
    out.extend_from_slice(
        concat!(
            "\n",
            "      --yyclass=NAME      name of C++ class\n",
            "      --header-file=FILE   create a C header file in addition to the scanner\n",
            "      --tables-file[=FILE] write tables to FILE\n\n",
            "Scanner behavior:\n",
            "  -7, --7bit              generate 7-bit scanner\n",
            "  -8, --8bit              generate 8-bit scanner\n",
            "  -B, --batch             generate batch scanner (opposite of -I)\n",
            "  -i, --case-insensitive  ignore case in patterns\n",
            "  -l, --lex-compat        maximal compatibility with original lex\n",
            "  -X, --posix-compat      maximal compatibility with POSIX lex\n",
            "  -I, --interactive       generate interactive scanner (opposite of -B)\n",
            "      --yylineno          track line count in yylineno\n\n",
            "Generated code:\n",
            "  -+,  --c++               generate C++ scanner class\n",
            "  -Dmacro[=defn]           #define macro defn  (default defn is '1')\n",
            "  -L,  --noline            suppress #line directives in scanner\n",
            "  -P,  --prefix=STRING     use STRING as prefix instead of \"yy\"\n",
            "  -R,  --reentrant         generate a reentrant C scanner\n",
            "       --bison-bridge      scanner for bison pure parser.\n",
            "       --bison-locations   include yylloc support.\n",
            "       --stdinit           initialize yyin/yyout to stdin/stdout\n",
            "       --nounistd          do not include <unistd.h>\n",
            "       --noFUNCTION        do not generate a particular FUNCTION\n\n",
            "Miscellaneous:\n",
            "  -c                      do-nothing POSIX option\n",
            "  -n                      do-nothing POSIX option\n",
            "  -?\n",
            "  -h, --help              produce this help message\n",
            "  -V, --version           report "
        )
        .as_bytes(),
    );
    out.extend_from_slice(prog_name);
    out.extend_from_slice(b" version\n");
    out
}

pub fn render_flex_version(prog_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(prog_name.len() + 8);
    out.extend_from_slice(prog_name);
    out.extend_from_slice(b" 2.6.4\n");
    out
}

pub fn render_bison_help(prog_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4200);
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(prog_name);
    out.extend_from_slice(
        concat!(
            " [OPTION]... FILE\n",
            "Generate a deterministic LR or generalized LR (GLR) parser employing\n",
            "LALR(1), IELR(1), or canonical LR(1) parser tables.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "The same is true for optional arguments.\n\n",
            "Operation Modes:\n",
            "  -h, --help                 display this help and exit\n",
            "  -V, --version              output version information and exit\n",
            "      --print-localedir      output directory containing locale-dependent data\n",
            "                             and exit\n",
            "      --print-datadir        output directory containing skeletons and XSLT\n",
            "                             and exit\n",
            "  -u, --update               apply fixes to the source grammar file and exit\n",
            "  -f, --feature[=FEATURES]   activate miscellaneous features\n\n",
            "FEATURES is a list of comma separated words that can include:\n",
            "  caret, diagnostics-show-caret\n",
            "                    show errors with carets\n",
            "  fixit, diagnostics-parseable-fixits\n",
            "                    show machine-readable fixes\n",
            "  syntax-only       do not generate any file\n",
            "  all               all of the above\n",
            "  none              disable all of the above\n\n",
            "Diagnostics:\n",
            "  -W, --warnings[=CATEGORY]  report the warnings falling in CATEGORY\n",
            "      --color[=WHEN]         whether to colorize the diagnostics\n",
            "      --style=FILE           specify the CSS FILE for colorizer diagnostics\n\n",
            "Warning categories include:\n",
            "  conflicts-sr      S/R conflicts (enabled by default)\n",
            "  conflicts-rr      R/R conflicts (enabled by default)\n",
            "  counterexamples, cex\n",
            "                    generate conflict counterexamples\n",
            "  dangling-alias    string aliases not attached to a symbol\n",
            "  deprecated        obsolete constructs\n",
            "  empty-rule        empty rules without %empty\n",
            "  midrule-values    unset or unused midrule values\n",
            "  precedence        useless precedence and associativity\n",
            "  yacc              incompatibilities with POSIX Yacc\n",
            "  other             all other warnings (enabled by default)\n",
            "  all               all the warnings except 'counterexamples', 'dangling-alias' and 'yacc'\n",
            "  no-CATEGORY       turn off warnings in CATEGORY\n",
            "  none              turn off all the warnings\n",
            "  error[=CATEGORY]  treat warnings as errors\n\n",
            "WHEN can be one of the following:\n",
            "  always, yes  colorize the output\n",
            "  never, no    don't colorize the output\n",
            "  auto, tty    colorize if the output device is a tty\n\n",
            "Tuning the Parser:\n",
            "  -L, --language=LANGUAGE          specify the output programming language\n",
            "  -S, --skeleton=FILE              specify the skeleton to use\n",
            "  -t, --debug                      instrument the parser for tracing\n",
            "                                   same as '-Dparse.trace'\n",
            "      --locations                  enable location support\n",
            "  -D, --define=NAME[=VALUE]        similar to '%define NAME VALUE'\n",
            "  -F, --force-define=NAME[=VALUE]  override '%define NAME VALUE'\n",
            "  -p, --name-prefix=PREFIX         prepend PREFIX to the external symbols\n",
            "                                   deprecated by '-Dapi.prefix={PREFIX}'\n",
            "  -l, --no-lines                   don't generate '#line' directives\n",
            "  -k, --token-table                include a table of token names\n",
            "  -y, --yacc                       emulate POSIX Yacc\n\n",
            "Output Files:\n",
            "  -H, --header=[FILE]           also produce a header file\n",
            "  -d                            likewise but cannot specify FILE (for POSIX Yacc)\n",
            "  -r, --report=THINGS           also produce details on the automaton\n",
            "      --report-file=FILE        write report to FILE\n",
            "  -v, --verbose                 same as '--report=state'\n",
            "  -b, --file-prefix=PREFIX      specify a PREFIX for output files\n",
            "  -o, --output=FILE             leave output to FILE\n",
            "  -g, --graph[=FILE]            also output a graph of the automaton\n",
            "      --html[=FILE]             also output an HTML report of the automaton\n",
            "  -x, --xml[=FILE]              also output an XML report of the automaton\n",
            "  -M, --file-prefix-map=OLD=NEW replace prefix OLD with NEW when writing file paths\n",
            "                                in output files\n\n",
            "THINGS is a list of comma separated words that can include:\n",
            "  states            describe the states\n",
            "  itemsets          complete the core item sets with their closure\n",
            "  lookaheads        explicitly associate lookahead tokens to items\n",
            "  solved            describe shift/reduce conflicts solving\n",
            "  counterexamples, cex\n",
            "                    generate conflict counterexamples\n",
            "  all               include all the above information\n",
            "  none              disable the report\n\n",
            "Report bugs to <bug-bison@gnu.org>.\n",
            "GNU Bison home page: <https://www.gnu.org/software/bison/>.\n",
            "General help using GNU software: <https://www.gnu.org/gethelp/>.\n",
            "Report translation bugs to <https://translationproject.org/team/>.\n",
            "For complete documentation, run: info bison.\n"
        )
        .as_bytes(),
    );
    out
}

pub static BISON_VERSION: &[u8] = concat!(
    "bison (GNU Bison) 3.8.2\n",
    "Written by Robert Corbett and Richard Stallman.\n\n",
    "Copyright (C) 2021 Free Software Foundation, Inc.\n",
    "This is free software; see the source for copying conditions.  There is NO\n",
    "warranty; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.\n"
)
.as_bytes();
