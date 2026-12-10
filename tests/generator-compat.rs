#![forbid(unsafe_code)]

use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock before Unix epoch")
            .as_nanos();
        let path =
            env::temp_dir().join(format!("rustbox-generator-{}-{nonce}", std::process::id()));
        fs::create_dir(&path).expect("create scratch directory");
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run<I, S>(program: &Path, args: I, cwd: &Path, input: &[u8]) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut child = Command::new(program)
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("start {}: {e}", program.display()));
    if !input.is_empty() {
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .expect("piped stdin")
            .write_all(input)
            .expect("write child input");
    }
    child.wait_with_output().expect("wait for child")
}

fn require_success(label: &str, output: Output) -> Output {
    assert!(
        output.status.success(),
        "{label} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn tool(name: &str) -> PathBuf {
    PathBuf::from(name)
}

fn generate(
    generator: &Path,
    source: &str,
    source_name: &str,
    output_name: &str,
    cwd: &Path,
) -> Output {
    fs::write(cwd.join(source_name), source).expect("write generator source");
    run(
        generator,
        [OsString::from("-o"), output_name.into(), source_name.into()],
        cwd,
        &[],
    )
}

fn compile(cwd: &Path, source: &str, executable: &str) {
    let mut args = vec!["-std=c11", "-D_POSIX_C_SOURCE=200809L", "-O1"];
    if env::var_os("RUSTBOX_SANITIZERS").is_some() {
        args.extend(["-fsanitize=address,undefined", "-fno-sanitize-recover=all"]);
    }
    args.extend([source, "-o", executable]);
    require_success("C compiler", run(&tool("cc"), args, cwd, &[]));
}

fn compare_generated_runtime(
    reference: &Path,
    candidate: &Path,
    source: &str,
    source_suffix: &str,
    input: &[u8],
    scratch: &Path,
) {
    let mut outputs = Vec::new();
    for (label, generator) in [("reference", reference), ("candidate", candidate)] {
        let directory = scratch.join(label);
        fs::create_dir_all(&directory).expect("create runtime directory");
        let input_name = format!("input.{source_suffix}");
        require_success(
            label,
            generate(generator, source, &input_name, "generated.c", &directory),
        );
        compile(&directory, "generated.c", "generated");
        let output = if env::var_os("RUSTBOX_VALGRIND").is_some() {
            run(
                &tool("valgrind"),
                [
                    "--quiet",
                    "--leak-check=full",
                    "--error-exitcode=99",
                    "./generated",
                ],
                &directory,
                input,
            )
        } else {
            run(
                &directory.join("generated"),
                [] as [&str; 0],
                &directory,
                input,
            )
        };
        outputs.push(require_success(label, output));
    }
    assert_eq!(
        outputs[0].stdout, outputs[1].stdout,
        "runtime stdout differs"
    );
    assert_eq!(
        outputs[0].stderr, outputs[1].stderr,
        "runtime stderr differs"
    );
}

fn flex_acceptance(reference: &Path, candidate: &Path, scratch: &Path) {
    let cases = [
        "%option noyywrap\n%%\n[[:alpha:] ]+ return 1;\n%%\n",
        "%option noyywrap\n%%\n[] \\t]+ return 1;\n%%\n",
        "%option noyywrap\n%%\n[^] \\n]+ return 1;\n%%\n",
        "%option\tnoyywrap\n%%\nx return 1;\n%%\n",
    ];
    for (index, source) in cases.iter().enumerate() {
        let directory = scratch.join(format!("flex-accept-{index}"));
        fs::create_dir(&directory).expect("create Flex acceptance directory");
        for (label, generator) in [("reference", reference), ("candidate", candidate)] {
            let output = generate(
                generator,
                source,
                "scanner.l",
                &format!("{label}.c"),
                &directory,
            );
            assert!(
                output.status.success(),
                "{label} rejected Flex case {index}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}

fn flex_comment_runtime(reference: &Path, candidate: &Path, scratch: &Path) {
    let source = r#"%option noyywrap
%{
#include <stdio.h>
%}
%%
x   return 10; /* line1
y   return 20; */
z   return 30;
%%
int main(void) { return yylex() == 0 ? 0 : 1; }
"#;
    compare_generated_runtime(reference, candidate, source, "l", b"y", scratch);
}

fn bison_runtime(reference: &Path, candidate: &Path, scratch: &Path) {
    let yyerror = r#"%locations
%{
#include <stdio.h>
int yylex(void);
void yyerror(const char *s) { (void)s; }
%}
%token X A B C
%%
start: X item C | error C { printf("%d..%d errors=%d\n", @1.first_column, @1.last_column, yynerrs); };
item: A B { YYERROR; };
%%
int yylex(void) {
  static int i;
  static const int token[] = {X, A, B, C, 0};
  static const int first[] = {10, 20, 30, 40, 50};
  yylloc.first_line = yylloc.last_line = 1;
  yylloc.first_column = first[i];
  yylloc.last_column = first[i] + 2;
  return token[i++];
}
int main(void) { return yyparse(); }
"#;
    compare_generated_runtime(
        reference,
        candidate,
        yyerror,
        "y",
        &[],
        &scratch.join("yyerror"),
    );

    let syntax = r#"%locations
%{
#include <stdio.h>
int yylex(void);
void yyerror(const char *s) { (void)s; }
%}
%token X A B C
%%
start: X A C | error C { printf("%d..%d errors=%d\n", @1.first_column, @1.last_column, yynerrs); };
%%
int yylex(void) {
  static int i;
  static const int token[] = {X, B, C, 0};
  static const int first[] = {10, 20, 30, 40};
  yylloc.first_line = yylloc.last_line = 1;
  yylloc.first_column = first[i];
  yylloc.last_column = first[i] + 2;
  return token[i++];
}
int main(void) { return yyparse(); }
"#;
    compare_generated_runtime(
        reference,
        candidate,
        syntax,
        "y",
        &[],
        &scratch.join("syntax"),
    );

    let yyerror_prefix = yyerror
        .replacen(
            "start: X item C | error C",
            "start: X item C | X error C",
            1,
        )
        .replace("@1.", "@2.");
    compare_generated_runtime(
        reference,
        candidate,
        &yyerror_prefix,
        "y",
        &[],
        &scratch.join("yyerror-prefix"),
    );

    let syntax_prefix = syntax
        .replacen("start: X A C | error C", "start: X A C | X error C", 1)
        .replace("@1.", "@2.");
    compare_generated_runtime(
        reference,
        candidate,
        &syntax_prefix,
        "y",
        &[],
        &scratch.join("syntax-prefix"),
    );
    let empty_prefix = yyerror_prefix
        .replace("X item C |", "X item C | X B |")
        .replace("item: A B", "item: %empty")
        .replace("{X, A, B, C, 0}", "{X, C, 0}")
        .replace("{10, 20, 30, 40, 50}", "{10, 40, 50}");
    compare_generated_runtime(
        reference,
        candidate,
        &empty_prefix,
        "y",
        &[],
        &scratch.join("empty-prefix"),
    );
}

fn bison_rejections(reference: &Path, candidate: &Path, scratch: &Path) {
    let invalid = [
        "%%\n'a': ;\n",
        "%%\nerror: ;\n",
        "%%\n$accept: ;\n",
        "%%\n@rustbox.0: ;\n",
        "%start error\n%%\ns: ;\n",
        "%start 'a'\n%%\ns: ;\n",
        "%token FOO 300 400\n%%\ns: FOO;\n",
        "%token FOO 'a' 300\n%%\ns: FOO;\n",
        "%union { int n; char *p; }\n%token A\n%%\ns: A { $$ = $1; };\n",
        "%destructor { }\n%token A\n%%\ns: A;\n",
    ];
    for (index, source) in invalid.iter().enumerate() {
        let directory = scratch.join(format!("bison-reject-{index}"));
        fs::create_dir(&directory).expect("create Bison rejection directory");
        for (label, generator) in [("reference", reference), ("candidate", candidate)] {
            let output = generate(
                generator,
                source,
                "parser.y",
                &format!("{label}.c"),
                &directory,
            );
            assert!(
                !output.status.success(),
                "{label} accepted invalid Bison case {index}"
            );
        }
    }
}

fn main() {
    let mut args = env::args_os();
    let _program = args.next();
    let candidate_bison = fs::canonicalize(args.next().expect("candidate bison path"))
        .expect("canonicalize candidate bison");
    let candidate_flex = fs::canonicalize(args.next().expect("candidate flex path"))
        .expect("canonicalize candidate flex");
    let reference_bison = args.next().map_or_else(|| tool("bison"), PathBuf::from);
    let reference_flex = args.next().map_or_else(|| tool("flex"), PathBuf::from);
    assert!(
        args.next().is_none(),
        "usage: generator-compat CANDIDATE_BISON CANDIDATE_FLEX [REFERENCE_BISON REFERENCE_FLEX]"
    );
    let scratch = Scratch::new();
    flex_acceptance(&reference_flex, &candidate_flex, &scratch.0);
    flex_comment_runtime(
        &reference_flex,
        &candidate_flex,
        &scratch.0.join("flex-comment"),
    );
    bison_runtime(&reference_bison, &candidate_bison, &scratch.0);
    bison_rejections(&reference_bison, &candidate_bison, &scratch.0);
    println!("generator compatibility: 5 Flex and 15 Bison cases passed");
}
