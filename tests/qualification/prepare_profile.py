"""Prepare a separate Linux fixture profile. The archived test tree stays immutable."""
from pathlib import Path
import difflib, hashlib, re, shutil, sys

here = Path(__file__).resolve().parent
archive = here.parents[1]/'backup/tests/imported/rbox/tests/posix'
out = Path(sys.argv[1]).resolve()
out.mkdir(parents=True)
shutil.copytree(archive, out/'posix')
shutil.copy(here/'Cargo.lock', out)
(out/'Cargo.toml').write_text((here/'Cargo.toml').read_text().split('[[test]]')[0] +
                              '[[test]]\nname = "profile"\npath = "profile.rs"\n')
(out/'profile.rs').write_text((here/'posix.rs').read_text().replace('../../backup/tests/imported/rbox/tests/', ''))
diff = []


def edit(name, digest, change):
    src = (archive/name).read_bytes()
    if hashlib.sha256(src).hexdigest() != digest:
        sys.exit('review changed archive source '+name)
    old = src.decode()
    new = change(old)
    diff.extend(difflib.unified_diff(old.splitlines(True), new.splitlines(True), 'archive/'+name, 'profile/'+name))
    (out/'posix'/name).write_text(new)


def sed(source):
    # A failed -i must fail the test even when it leaves the file unchanged.
    return source.replace('if result.0 == 0 {', 'assert_success(&result);\n    {')


def alternate(source):
    # The alternate suite expects text lines. Supply complete lines here.
    # contracts.py separately checks the exact original, unterminated bytes.
    names = """basic_substitute global_substitute multiple_expr script_file address_range
        line_address last_line regex_address alternate_delimiter backreference ampersand
        transform branch_loop next_append interval ere_alternation subst_nth subst_icase
        brace_group zero_range""".split()
    for name in names:
        start = source.index('fn posix_sed_'+name+'()')
        end = source.index('\n}', start)
        block, count = re.subn(r'(, b"[^"]+)("\);)', r'\1\\n\2', source[start:end])
        if count != 1:
            sys.exit('unexpected sed fixture '+name)
        source = source[:start]+block+source[end:]
    return (sed(source)
            .replace('write(&input, "hello world")', r'write(&input, "hello world\n")')
            .replace('write(&file, "hello")', r'write(&file, "hello\n")')
            .replace('(&bak).unwrap(), "hello"', r'(&bak).unwrap(), "hello\n"')
            .replace(r'''"callnum='92'\n"''', r'''"callnum='92'\ncallnum='SYS_ify (foo)'\n"''')
            .replace('assert!(result.1.contains("sed (Rbox)"));\n    assert!(result.1.contains("4.10-compatible"));',
                     r'assert_eq!(result.1, "rustbox sed (sedes 0.3.0)\n");'))


edit('sed.rs', 'f1b09923d9cb91a8aefe8a008e55b373deab680b8710e1751735db762766d3ff', alternate)
edit('text/sed.rs', '473fc57463a340ec41d20689bc4311366df4db5d836c97548dac1707e74363d6',
     lambda s: sed(s).replace(r'"c\nb\na"', r'"c\nb\na\n"'))
edit('text/awk.rs', '4c50318eace71d56b9df67a0a63651e60f4e7efef82a451f590ed369ea92f765',
     lambda s: s.replace(r'gsub(/a/,\"\\&\")', r'gsub(/a/,\"\\\\&\")')
                .replace('while (getline < file)', 'while ((getline < file) > 0)')
                .replace('"awk", "-v", &format!("file={}", input.display()), program',
                         '"awk", "--input", input.to_str().unwrap(), "-v", &format!("file={}", input.display()), program'))
# Fill the pipe before launch. Writing after spawn races a correct early exit.
edit('text/head.rs', 'f19d12c4ec47326468d5ff1c60d026a1bda34d6d17937c78b8051abd7908af01',
     lambda s: s.replace('''    let result = run_with_stdin(&["head", "--help"], b"should not be read");
    assert_eq!(result.0, 0);
    assert!(result.1.to_lowercase().contains("usage"));''', '''    use std::io::{pipe, Read, Write};
    let (mut reader, mut writer) = pipe().unwrap();
    let data = b"should not be read";
    writer.write_all(data).unwrap();
    drop(writer);
    let out = std::process::Command::new(get_rbox_path()).args(["head", "--help"])
        .stdin(reader.try_clone().unwrap()).output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).to_lowercase().contains("usage"));
    let mut left = Vec::new();
    reader.read_to_end(&mut left).unwrap();
    assert_eq!(left, data);'''))
(out/'changes.diff').write_text(''.join(diff))
