#!/bin/sh
# Reference comparison on valid inputs, partial tokens and syntax-error recovery.
set -eu
bison=$(realpath "$1")
flex=$(realpath "$2")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
cat > parser.y <<'Y'
%locations
%{
#include <stdio.h>
int yylex(void);
void yyerror(const char *s) { puts(s); }
%}
%union {int n;}
%token A B
%destructor { printf("drop %d\n", @$.first_column); } A
%%
start: A { $<n>$ = $<n>1 + 4; } B
         { printf("%d %d %d %d\n", $<n>2, @1.first_column, @2.last_column, @3.last_column); }
     ;
%%
int main(void) {return yyparse();}
Y
cat > scanner.l <<'L'
%option noyywrap nounput noinput
%{
#include "parser.h"
static int column;
#define YY_USER_ACTION yylloc.first_column=column+1; column+=yyleng; yylloc.last_column=column;
%}
%%
a{2,3}     { yylval.n=yyleng; return A; }
b{2}+      return B;
\n         ;
.          return '?';
%%
L
for pair in oracle rustbox; do
  case $pair in oracle) b=bison; f=flex;; rustbox) b=$bison; f=$flex;; esac
  "$b" -o parser.c --defines=parser.h parser.y
  "$f" -o scanner.c scanner.l
  ${CC:-cc} ${CFLAGS:--O1} -o "$pair" parser.c scanner.c
done
for input in aabb aaabbbb aaab b abaabbb; do
  for pair in oracle rustbox; do
    rc=0; printf '%s\n' "$input" | ./"$pair" >"$pair.out" || rc=$?; echo "$rc" >> "$pair.out"
  done
  cmp oracle.out rustbox.out
done

for pattern in 'x{0}' 'x{0,0}' 'x{0,}' 'x{3,2}'; do
    printf '%%%%\n%s ;\n' "$pattern" > invalid.l
    if "$flex" -o invalid.c invalid.l 2>/dev/null; then exit 1; fi
done
