#!/bin/sh
# Compile the two generators' output and compare its behavior with GNU's.
set -eu
bison=$(realpath "$1")
flex=$(realpath "$2")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
cat > parser.y <<'YACC'
%{
#include <stdio.h>
#include <stdlib.h>
int yylex(void);
void yyerror(const char *s) { puts(s); }
%}
%token END_OF_FILE
%destructor { printf("dispose %d\n", $$); } start
%%
start: END_OF_FILE { $$ = 42; };
%%
int main(void) { yydebug = getenv("TRACE_PARSE") != NULL; return yyparse(); }
YACC
cat > scanner.l <<'LEX'
%{
#include "parser.h"
%}
%%
x$         return END_OF_FILE;
\n         ;
<<EOF>>    { puts("eof"); return 0; }
.          return '?';
%%
int yywrap(void) { puts("wrap"); return 1; }
LEX
for impl in reference rustbox; do
    case $impl in
        reference) parser=bison; scanner=flex ;;
        rustbox) parser=$bison; scanner=$flex ;;
    esac
    "$parser" -t -o parser.c --defines=parser.h parser.y
    "$scanner" -o scanner.c scanner.l
    ${CC:-cc} ${CFLAGS:-} -o "$impl" parser.c scanner.c
done
for data in 'x\n' 'x' '' 'y\n' 'xx\n'; do
    printf '%b' "$data" >input
    for impl in reference rustbox; do
        rc=0
        ./"$impl" <input >"$impl.out" 2>"$impl.err" || rc=$?
        echo "$rc" >"$impl.status"
    done
    for field in status out err; do cmp "reference.$field" "rustbox.$field"; done
done
printf 'x\n' | TRACE_PARSE=1 ./rustbox >/dev/null 2>trace
grep -q 'Shifting' trace && grep -q 'Reducing' trace
