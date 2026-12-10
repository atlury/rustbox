#!/bin/sh
# An unranked final terminal (:) in a ternary rule permits the default shift.
set -eu
binary=$(realpath "${1:?rustbox executable required}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
cat >expr.y <<'GRAMMAR'
%{
#include <stdio.h>
static int yylex(void);
static void yyerror(const char *message) { puts(message); }
%}
%token NUMBER
%left '+'
%right '?'
%expect 2
%%
input: expr { printf("%d\n", $1); };
expr: NUMBER | expr '+' expr { $$ = $1 + $3; }
             | expr '?' expr ':' expr { $$ = $1 ? $3 : $5; };
%%
static int yylex(void) {
    int c = getchar();
    if (c >= '0' && c <= '9') { yylval = c - '0'; return NUMBER; }
    return c == EOF ? 0 : c;
}
int main(void) { return yyparse(); }
GRAMMAR
"$binary" bison -o expr.c expr.y
cc expr.c -o expr
test "$(printf '1?2:3+4' | ./expr)" = 2
test "$(printf '0?2:3+4' | ./expr)" = 7
