#!/usr/bin/env python3
"""Compare GNU UTF-8 decoding and scalar UTF-8 response boundaries."""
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


RUST_RUNNER = r'''
#[allow(dead_code)] mod utf8;
use std::io::{Read, Write};
fn main() {
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).unwrap();
    let mut output = Vec::new();
    for record in input.chunks_exact(7) {
        let (width, value): (i32, u32) = match utf8::decode(&record[1..1 + usize::from(record[0])]) {
            utf8::Decoded::Character(width, value) => (width as i32, value),
            utf8::Decoded::Invalid => (-1, 0),
            utf8::Decoded::Incomplete => (-2, 0),
        };
        output.extend_from_slice(&width.to_le_bytes());
        output.extend_from_slice(&value.to_le_bytes());
    }
    std::io::stdout().write_all(&output).unwrap();
}
'''


def encoded(value, width):
    if width == 1:
        return bytes([value])
    result = [0] * width
    for index in range(width - 1, 0, -1):
        result[index] = 0x80 | (value & 0x3f)
        value >>= 6
    result[0] = [0, 0, 0xc0, 0xe0, 0xf0, 0xf8, 0xfc][width] | value
    return bytes(result)


def main():
    for tool in ["cc", "rustc", "localedef"]:
        if shutil.which(tool) is None:
            print(f"SKIP cp UTF-8: requires {tool}")
            return 77
    repository = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location("japanese", Path(__file__).with_name("cp-japanese.py"))
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    candidate = Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve()
    oracle = Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp"
    with tempfile.TemporaryDirectory(prefix="rbox-cp-utf8-") as work:
        root = Path(work)
        (root / "reference.c").write_text(helper.C_ORACLE)
        (root / "decoder.rs").write_text(RUST_RUNNER)
        shutil.copyfile(repository / "src/io/gnu_locale/characters/utf8.rs", root / "utf8.rs")
        subprocess.run(["cc", "-O2", "-DINPUT_RECORD_SIZE=7", str(root / "reference.c"),
                        "-o", str(root / "reference")], check=True, timeout=30)
        subprocess.run(["rustc", "--edition=2021", "-O", str(root / "decoder.rs"),
                        "-o", str(root / "decoder")], check=True, timeout=30)
        sequences = [chr(value).encode() for value in range(0x110000) if not 0xd800 <= value <= 0xdfff]
        scalars = len(sequences)
        sequences += [bytes([first, second]) for first in range(256) for second in range(256)]
        sequences += [bytes([first]) for first in range(128, 256)]
        boundaries = [0, 0x7f, 0x80, 0x7ff, 0x800, 0xd7ff, 0xd800, 0xdfff,
                      0xe000, 0xffff, 0x10000, 0x10ffff, 0x110000, 0x1fffff,
                      0x200000, 0x3ffffff, 0x4000000, 0x7fffffff]
        for value in boundaries:
            for width in range(2, 7):
                if value >= 1 << (5 * width + 1):
                    continue
                sequence = encoded(value, width)
                sequences += [sequence[:end] for end in range(1, width + 1)]
                for index in range(1, width):
                    for byte in [0, 0x7f, 0xc0, 0xff]:
                        sequences.append(sequence[:index] + bytes([byte]) + sequence[index + 1:])
        rng = random.Random(20260906)
        sequences += [bytes(rng.randrange(256) for _ in range(rng.randrange(1, 7))) for _ in range(2048)]
        corpus = b"".join(bytes([len(value)]) + value.ljust(6, b"\0") for value in sequences)
        expected = subprocess.run([str(root / "reference"), "C.UTF-8"], input=corpus,
                                  capture_output=True, check=True, timeout=30).stdout
        actual = subprocess.run([str(root / "decoder")], input=corpus,
                                capture_output=True, check=True, timeout=30).stdout
        assert len(expected) == len(actual) == len(sequences) * 8
        mismatches = [(sequence, struct.unpack_from("<iI", expected, index * 8),
                       struct.unpack_from("<iI", actual, index * 8))
                      for index, sequence in enumerate(sequences)
                      if expected[index * 8:index * 8 + 8] != actual[index * 8:index * 8 + 8]]
        if mismatches:
            print(f"FAIL GNU UTF-8 decoder: {len(mismatches)} differences; first twenty: {mismatches[:20]!r}")
            return 1
        print(f"GNU UTF-8 decoder: {len(sequences)} pass, including all {scalars} Unicode scalars", flush=True)
        locales = root / "locales"
        locales.mkdir()
        locale = "en_US.UTF-8"
        subprocess.run(["localedef", "--no-archive", "-i", "en_US", "-f", "UTF-8", str(locales / locale)],
                       check=True, capture_output=True, timeout=30)
        environment = {key: value for key, value in os.environ.items()
                       if not key.startswith("LC_") and key not in ("LOCPATH", "GCONV_PATH", "POSIXLY_CORRECT")}
        environment.update(LC_ALL=locale, LOCPATH=str(locales), LANGUAGE="C", LANG="C")
        message = locales / locale / "LC_MESSAGES/SYS_LC_MESSAGES"
        original = message.read_bytes()
        patterns = ["^[yY]", "^y$", "^.$", "^[^a]$", "y|y.", "x.*y", "^$", "$", "",
                    "^[[:alpha:]]+$", "^[[:digit:]]+$", "^[はハ]", "^はい$", "y", "^.*$", "y.*$"]
        replies = [value.encode() for value in ["", "y", "Y", "n", "yes", "xy", "はい", "は", "ハ", "123", "é", "😀"]]
        for malformed in [b"\xff", b"\xc0\x80", b"\xed\xa0\x80", b"\xe0\x80", b"\xe2\x82", b"\xe2("]:
            replies += [malformed, b"y" + malformed, malformed + b"y", b"x" + malformed + b"y"]
        replies += [b"y\0\xff", "はい".encode() + b"\xff", b"\xff\xff", b"y\xffy", b"y\xff\0"]
        passed = failed = 0
        for pattern in patterns:
            category = bytearray(original)
            struct.pack_into("=I", category, 8, len(category))
            category.extend(pattern.encode() + b"\0")
            message.write_bytes(category)
            for reply in replies:
                expected = helper.response(oracle, reply + b"\n", environment)
                actual = helper.response(candidate, reply + b"\n", environment)
                ok = expected == actual
                passed += ok
                failed += not ok
                if not ok:
                    print(f"FAIL UTF-8 {pattern!r} {reply!r}\nGNU: {expected!r}\nRbox: {actual!r}")
        print(f"GNU scalar UTF-8 response boundaries: {passed} pass, {failed} fail")
        extended_passed = extended_failed = 0
        for pattern in ["^y", "^y.$", "^[yY].$", "^.$", "^は.$", "^\ue000.$"]:
            category = bytearray(original)
            struct.pack_into("=I", category, 8, len(category))
            category.extend(pattern.encode() + b"\0")
            message.write_bytes(category)
            for sequence in [b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"\xf8\x88\x80\x80\x80", b"\xfd\xbf\xbf\xbf\xbf\xbf"]:
                for prefix in [b"", b"y", "は".encode(), "\ue000".encode()]:
                    reply = prefix + sequence + b"\n"
                    expected = helper.response(oracle, reply, environment)
                    actual = helper.response(candidate, reply, environment)
                    ok = expected == actual
                    extended_passed += ok
                    extended_failed += not ok
                    if not ok:
                        print(f"FAIL optimized UTF-8 period {pattern!r} {reply!r}\nGNU: {expected!r}\nRbox: {actual!r}")
        print(f"GNU optimized UTF-8 period profile: {extended_passed} pass, {extended_failed} fail")
        return bool(failed or extended_failed)


if __name__ == "__main__":
    raise SystemExit(main())
