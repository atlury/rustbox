#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# The states after ac and bc share their LR(0) items, but reduce differently.
set -eu
binary=$(realpath "${1:?rustbox executable required}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
cat >split.y <<'GRAMMAR'
%{
#include <stdio.h>
static const char *input;
static int yylex(void) { return *input ? *input++ : 0; }
static void yyerror(const char *s) { (void)s; }
%}
%define lr.type canonical-lr
%expect 0
%%
start: 'a' left 'd'  { puts("ald"); }
     | 'b' left 'e'  { puts("ble"); }
     | 'a' right 'e' { puts("are"); }
     | 'b' right 'd' { puts("brd"); };
left: 'c';
right: 'c';
%%
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    input = argv[1];
    return yyparse();
}
GRAMMAR
"$binary" bison -o split.c split.y
cc split.c -o split
test "$(./split acd)" = ald
test "$(./split bce)" = ble
test "$(./split ace)" = are
test "$(./split bcd)" = brd
if ./split acc; then exit 1; fi
