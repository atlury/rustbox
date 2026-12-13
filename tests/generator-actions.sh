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

# Flex 2.6.4 requires a positive lower bound for an open-ended repetition.
for p in 'x{3,2}' 'x{0,}' 'x{0}' 'x{0,0}' 'x{0,2}' 'x{1,}'; do
    printf '%%%%\n%s ;\n' "$p" > range.l
    oracle=0; flex -o oracle.c range.l 2>/dev/null || oracle=$?
    actual=0; "$flex" -o candidate.c range.l 2>/dev/null || actual=$?
    test "$oracle" -eq "$actual"
done
for comment in '/* note */ %option noyywrap' '/* note */%option reentrant'; do
    printf '%s\n%%%%\nx ;\n' "$comment" > comment.l
    for f in flex "$flex"; do
        if "$f" -o candidate.c comment.l 2>/dev/null; then exit 1; fi
    done
done
cat > comment.l <<'L'
/* first */ /* second
ends here */
%option noyywrap
%%
x return 0;
%%
int main(void) { return yylex(); }
L
"$flex" -o candidate.c comment.l
${CC:-cc} ${CFLAGS:--O1} candidate.c -o candidate
printf x | ./candidate

cat > escape.y <<'Y'
%{
#include <stdio.h>
int yylex(void) { return getchar(); }
void yyerror(const char *s) { puts(s); }
%}
%token '\012'
%left '\x0a'
%%
start: '\n' '\040' '\xFf' '\a' '\v' '\?' '\'' '\\' %prec '\12' { puts("escaped"); };
%%
int main(void) { return yyparse(); }
Y
for b in bison "$bison"; do
    "$b" -o escape.c escape.y
    ${CC:-cc} ${CFLAGS:--O1} escape.c -o escape
    printf '\012\040\377\007\013\077\047\134' | ./escape >actual
    grep -qx escaped actual
done
for lit in '\0' '\000' '\x00' '\400' '\x100' '\x' '\q' '\1234'; do
    printf "%%%%\ns: '%s';\n" "$lit" >bad.y
    for b in bison "$bison"; do
        if "$b" -o bad.c bad.y 2>/dev/null; then exit 1; fi
    done
done

# The action owns its current RHS on YYERROR. Recovery still destroys other popped frames.
cat > ownership.y <<'Y'
%{
#include <stdio.h>
#include <stdlib.h>
int yylex(void);
void yyerror(const char *s) { puts(s); }
%}
%union { int *ptr; }
%token <ptr> OUTER INNER
%destructor { printf("destroy %d\n", *$$); free($$); } OUTER INNER
%%
start: OUTER item | error { puts("recovered"); };
item: INNER { printf("action %d\n", *$1); free($1); YYERROR; };
%%
int yylex(void) {
    static int n;
    if (++n > 2) return 0;
    yylval.ptr = malloc(sizeof *yylval.ptr);
    if (!yylval.ptr) exit(2);
    *yylval.ptr = n;
    return n == 1 ? OUTER : INNER;
}
int main(void) { return yyparse(); }
Y
printf 'action 2\ndestroy 1\nrecovered\n' >expected
for b in bison "$bison"; do
    "$b" -o ownership.c ownership.y
    ${CC:-cc} ${CFLAGS:--O1} ownership.c -o ownership
    ./ownership >actual
    cmp expected actual
done

cat >pure.y <<'Y'
%{
#include <stdio.h>
static int yylex(int *, int *);
static void yyerror(int *x, const char *s) { (void)x; puts(s); }
%}
%define api.pure full
%parse-param {int *x}
%lex-param {int *x}
%token VALUE
%%
s: VALUE { if ($1 == 0) YYABORT; x[1] = $1 + 3; };
%%
static int yylex(int *v, int *x) {
    if (*x < 0) return 0;
    *v = *x;
    *x = -1;
    return VALUE;
}
int main(void) {
    int a[] = {4, 0}, b[] = {0, 0};
    return yyparse(a) || a[1] != 7 || yyparse(b) != 1 || b[1] != 0;
}
Y
for b in bison "$bison"; do
    "$b" -p unit_ -o pure.c pure.y
    ${CC:-cc} ${CFLAGS:--O1} pure.c -o pure
    ./pure
done
for directive in '%define api.value.type {int}' '%locations %define api.pure full' \
                 '%code requires {typedef int x;}' '%code provides {int f(void);}'; do
    printf '%s\n%%%%\ns: ;\n' "$directive" >feature.y
    if "$bison" -o feature.c feature.y 2>err; then exit 1; fi
    grep -q 'unsupported' err
done
for opt in 'prefix="rb"' 'reentrant' 'bison-bridge'; do
    printf '%%option %s\n%%%%\nx ;\n' "$opt" >feature.l
    if "$flex" -o feature.c feature.l 2>err; then exit 1; fi
    grep -q 'unsupported scanner option' err
done
