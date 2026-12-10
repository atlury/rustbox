#!/usr/bin/env python3
"""Check GNU Japanese decoders exhaustively and cp's use of their characters."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import importlib.util
import os
from pathlib import Path
import random
import shutil
import struct
import subprocess
import tempfile


C_ORACLE = r'''
#include <locale.h>
#include <stdint.h>
#include <stdio.h>
#include <uchar.h>
#ifndef INPUT_RECORD_SIZE
#define INPUT_RECORD_SIZE 4
#endif
int main(int argc, char **argv) {
  if (argc != 2 || !setlocale(LC_ALL, argv[1])) return 2;
  unsigned char record[INPUT_RECORD_SIZE], output[8];
  while (fread(record, 1, sizeof record, stdin) == sizeof record) {
    mbstate_t state = {0};
    char32_t character = 0;
    size_t n = mbrtoc32(&character, (char *)record + 1, record[0], &state);
    int32_t width = n == (size_t)-1 ? -1 : n == (size_t)-2 ? -2 : n == 0 ? 1 : (int32_t)n;
    if (width < 0) character = 0;
    for (int i = 0; i < 4; ++i) {
      output[i] = (uint32_t)width >> (8 * i);
      output[i+4] = (uint32_t)character >> (8 * i);
    }
    if (fwrite(output, 1, 8, stdout) != 8) return 3;
  }
  return ferror(stdin) || fflush(stdout);
}
'''

RUST_RUNNER = r'''
mod decoded;
mod japanese;
use std::io::{Read, Write};
fn main() {
    let euc = std::env::args().nth(1).unwrap() == "EUC-JP";
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).unwrap();
    let mut output = Vec::new();
    for record in input.chunks_exact(4) {
        let input = &record[1..1 + usize::from(record[0])];
        let decoded = if euc { japanese::euc_jp(input) } else { japanese::shift_jis(input) };
        let (width, character): (i32, u32) = match decoded {
            japanese::Decoded::Character(width, character) => (width as i32, character),
            japanese::Decoded::Invalid => (-1, 0),
            japanese::Decoded::Incomplete => (-2, 0),
        };
        output.extend_from_slice(&width.to_le_bytes());
        output.extend_from_slice(&character.to_le_bytes());
    }
    std::io::stdout().write_all(&output).unwrap();
}
'''


def response(binary, reply, environment):
    with tempfile.TemporaryDirectory(prefix="rbox-cp-japanese-response-") as work:
        root = Path(work)
        (root / "source").write_bytes(b"new data")
        (root / "target").write_bytes(b"old data")
        command = ["cp"] if binary.name == "cp" else [str(binary), "cp"]
        result = subprocess.run(command + ["-i", "--debug", "source", "target"], executable=binary,
                                cwd=root, env=environment, input=reply, capture_output=True, timeout=10)
        return result.returncode, result.stdout, result.stderr, (root / "target").read_bytes()


def main():
    for executable in ["localedef", "cc", "rustc"]:
        if shutil.which(executable) is None:
            print(f"SKIP Japanese cp: requires {executable}")
            return 77
    repository = Path(__file__).resolve().parents[2]
    candidate = Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve()
    oracle = Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp"
    spec = importlib.util.spec_from_file_location("character_quoting", Path(__file__).with_name("cp-character-quoting.py"))
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    passed = failed = decoded_passed = response_passed = response_failed = 0
    with tempfile.TemporaryDirectory(prefix="rbox-cp-japanese-") as work:
        root = Path(work)
        locales = root / "locales"
        locales.mkdir()
        (root / "oracle.c").write_text(C_ORACLE)
        (root / "decoder.rs").write_text(RUST_RUNNER)
        source = repository / "src/io/gnu_locale/characters"
        shutil.copyfile(source / "decoded.rs", root / "decoded.rs")
        shutil.copyfile(source / "japanese.rs", root / "japanese.rs")
        (root / "japanese").mkdir()
        shutil.copyfile(source / "japanese/tables.rs", root / "japanese/tables.rs")
        subprocess.run(["cc", "-O2", str(root / "oracle.c"), "-o", str(root / "oracle")], check=True, timeout=30)
        subprocess.run(["rustc", "--edition=2021", "-O", str(root / "decoder.rs"), "-o", str(root / "decoder")], check=True, timeout=30)
        for encoding in ["EUC-JP", "SHIFT_JIS"]:
            locale = "ja_JP." + encoding
            compiled = subprocess.run(["localedef", "--no-archive", "-i", "ja_JP", "-f", encoding,
                                       str(locales / locale)], capture_output=True, timeout=30)
            # Shift_JIS localedef warns about its non-ASCII-compatible character
            # set. The native oracle must still accept the complete locale below.
            if compiled.returncode not in (0, 1) or not (locales / locale / "LC_CTYPE").is_file():
                raise RuntimeError(compiled.stderr.decode(errors="replace"))
            environment = {key: value for key, value in os.environ.items()
                           if not key.startswith("LC_") and key not in ("LOCPATH", "GCONV_PATH")}
            environment.update(LC_ALL=locale, LOCPATH=str(locales), LANGUAGE="C")
            sequences = [bytes([first]) for first in range(256)]
            sequences += [bytes([first, second]) for first in range(256) for second in range(256)]
            if encoding == "EUC-JP":
                sequences += [bytes([0x8f, second, third]) for second in range(256) for third in range(256)]
            corpus = b"".join(bytes([len(value)]) + value.ljust(3, b"\0") for value in sequences)
            expected = subprocess.run([str(root / "oracle"), locale], input=corpus, env=environment,
                                      capture_output=True, check=True, timeout=30).stdout
            actual = subprocess.run([str(root / "decoder"), encoding], input=corpus,
                                    capture_output=True, check=True, timeout=30).stdout
            assert len(expected) == len(actual) == len(sequences) * 8
            disagreements = [(sequence, struct.unpack_from("<iI", expected, index * 8),
                              struct.unpack_from("<iI", actual, index * 8))
                             for index, sequence in enumerate(sequences)
                             if expected[index * 8:index * 8 + 8] != actual[index * 8:index * 8 + 8]]
            if disagreements:
                print(f"FAIL {encoding} decoder: {len(disagreements)} mismatches, first twenty: {disagreements[:20]!r}")
                return 1
            decoded_passed += len(sequences)
            print(f"{encoding} decoder: {len(sequences)} pass", flush=True)
            rng = random.Random(20260906)
            names = [b"x" + bytes([first]) for first in range(128, 256)]
            names += [b"x" + rng.choice(sequences) for _ in range(96)]
            names += [b"x" + bytes([first, second]) for first in [0x81, 0x8e, 0x8f, 0xa4, 0xe0]
                      for second in [0x40, 0x5b, 0x5c, 0x5e, 0x60, 0x7c, 0xa1, 0xa2, 0xdf, 0xff]]
            names += [b"x" + text.encode("euc_jp" if encoding == "EUC-JP" else "shift_jis")
                      for text in ["日本語", "あ'い", "\u3000", "\uff76\uff85", "‘value’"]]
            names += [b"x\x8f\xa2", b"x\x8f\xa2\xaf", b"x\x82\xa0'", b"x\x81\x5c'", b"x\x81\x5c\x80"]
            names = sorted(set(name for name in names if b"\0" not in name and b"/" not in name))
            overrides = {"LC_ALL": locale, "LOCPATH": str(locales)}
            for name in names:
                for action in ["copy", "missing", "interactive", "write-error", "option"]:
                    if action == "option":
                        results = []
                        for binary, command in [(oracle, [b"cp"]), (candidate, [os.fsencode(candidate), b"cp"])]:
                            result = subprocess.run(command + [b"--reflink=" + name], executable=binary,
                                                    env=environment, capture_output=True, timeout=10)
                            results.append((result.returncode, result.stdout, result.stderr))
                        expected, actual = results
                    else:
                        expected = helper.run([os.fsencode(oracle)], name, action, overrides)
                        actual = helper.run([os.fsencode(candidate), b"cp"], name, action, overrides)
                    ok = expected == actual
                    passed += ok
                    failed += not ok
                    if not ok:
                        print(f"FAIL {encoding} {name!r} {action}\nGNU: {expected!r}\nRbox: {actual!r}")
            print(f"{encoding} cp cases complete", flush=True)
            codec = "euc_jp" if encoding == "EUC-JP" else "shift_jis"
            replies = [text.encode(codec) + b"\n" for text in
                       ["", "y", "Y", "yes", "n", "no", "はい", "は", "ハ", "いいえ", "ｙ", "Ｙ",
                        "日本語", "日abc語", "あいう", "あえ", "abc", "123", "~", "\\"]]
            replies += [b"y\xff\n", b"\xffy\n", b"\x8f\xa2\n", b"\x81\n", b"y\0n\n",
                        b"\xff\n", b"x\xffy\n", b"\xff\xff\n"]
            message_file = locales / locale / "LC_MESSAGES/SYS_LC_MESSAGES"
            original_messages = message_file.read_bytes()
            patterns = [None, "^[yY]$", "^はい$", "^[はハ]", "^日.*語$", "^[[:alpha:]]+$",
                        "^[[:digit:]]+$", r"^\\$", r"^[\]$", "^~$", "^ｙ$", "^あ[い-え]$",
                        "^.$", "^[^a]$", "y", "y|y.", "x.*y", "^$", "$", ""]
            for pattern in patterns:
                if pattern is not None:
                    category = bytearray(original_messages)
                    struct.pack_into("=I", category, 8, len(category))
                    category.extend(pattern.encode(codec) + b"\0")
                    message_file.write_bytes(category)
                for reply in replies:
                    expected = response(oracle, reply, environment)
                    actual = response(candidate, reply, environment)
                    ok = expected == actual
                    response_passed += ok
                    response_failed += not ok
                    if not ok:
                        print(f"FAIL response {encoding} {pattern!r} {reply!r}\nGNU: {expected!r}\nRbox: {actual!r}")
            message_file.write_bytes(original_messages)
    print(f"GNU Japanese decoding: {decoded_passed} pass; cp: {passed} pass, {failed} fail; "
          f"responses: {response_passed} pass, {response_failed} fail")
    return bool(failed or response_failed)


if __name__ == "__main__":
    raise SystemExit(main())
