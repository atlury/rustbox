#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Compare generated code, reports, diagnostics and destructor calls for two starts.
set -eu
binary=$(realpath "${1:?rustbox executable required}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
mkdir gnu rustbox
cat >g.y <<'GRAMMAR'
%{
#include <stdio.h>
static const char *input;
static int drops;
static int yylex(void);
static void yyerror(const char *msg) { (void)msg; }
%}
%start first second
%destructor { ++drops; } <>
%%
first: 'a' { $$ = $1 + 3; }[value] 'x' { $$ = $value + $3; };
second: 'b' 'y' { $$ = $1 + $2; };
%%
static int yylex(void) { yylval = 1; return *input ? *input++ : 0; }
int main(void) {
    input = "a";
    int failed = yyparse_first().yystatus;
    printf("%d %d\n", failed, drops);
    input = "by";
    return failed != 1 || yyparse_second().yystatus != 0;
}
GRAMMAR
for kind in gnu rustbox; do
    cp g.y "$kind/"
    (
        cd "$kind"
        set -- bison
        if [ "$kind" = rustbox ]; then set -- "$binary" bison; fi
        "$@" -Werror -d -v -o p.c g.y 2>diagnostics
        cc p.c -o parser
        ./parser >result
    )
done
for file in diagnostics p.c p.h p.output result; do cmp "gnu/$file" "rustbox/$file"; done
