#!/usr/bin/env python3
"""Compare GNU EUC-KR, GB2312, GBK, Big5 and GB18030, CP932 and UHC decoding and cp filename/prompt behavior."""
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


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


RUST_RUNNER = r'''
mod decoded;
mod euc;
mod chinese;
mod gb18030;
mod windows;
use std::io::{Read, Write};
fn main() {
    let decode = match std::env::args().nth(1).unwrap().as_str() {
        "EUC-KR" => euc::euc_kr,
        "GB2312" => euc::euc_cn,
        "GBK" => chinese::gbk,
        "BIG5" => chinese::big5,
        "GB18030" => gb18030::decode,
        "WINDOWS-31J" => windows::cp932,
        "CP949" => windows::uhc,
        _ => panic!("unknown encoding"),
    };
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).unwrap();
    let mut output = Vec::new();
    for record in input.chunks_exact(5) {
        let (width, character): (i32, u32) = match decode(&record[1..1 + usize::from(record[0])]) {
            decoded::Decoded::Character(width, character) => (width as i32, character),
            decoded::Decoded::Invalid => (-1, 0),
            decoded::Decoded::Incomplete => (-2, 0),
        };
        output.extend_from_slice(&width.to_le_bytes());
        output.extend_from_slice(&character.to_le_bytes());
    }
    std::io::stdout().write_all(&output).unwrap();
}
'''


def main():
    for executable in ['localedef', 'cc', 'rustc']:
        if shutil.which(executable) is None:
            print(f'SKIP EUC cp: requires {executable}')
            return 77
    japanese = module('japanese_cp', 'cp-japanese.py')
    quoting = module('character_quoting', 'cp-character-quoting.py')
    candidate = Path(os.environ.get('RBOX_PATH', 'target/release/rbox')).resolve()
    oracle = Path(os.environ.get('RBOX_GNU_PREFIX', '/opt/gnu/coreutils-9.11')) / 'bin/cp'
    source = Path(__file__).resolve().parents[2] / 'src/io/gnu_locale/characters'
    decoded_passed = passed = failed = response_passed = response_failed = 0
    with tempfile.TemporaryDirectory(prefix='rbox-cp-euc-') as work:
        root = Path(work)
        locales = root / 'locales'
        locales.mkdir()
        (root / 'oracle.c').write_text(japanese.C_ORACLE)
        (root / 'decoder.rs').write_text(RUST_RUNNER)
        for filename in ['decoded.rs', 'euc.rs', 'euc/tables.rs', 'chinese.rs', 'chinese/tables.rs', 'gb18030.rs', 'gb18030/tables.rs', 'windows.rs', 'windows/tables.rs']:
            target = root / filename
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source / filename, target)
        subprocess.run(['cc', '-O2', '-DINPUT_RECORD_SIZE=5', str(root / 'oracle.c'), '-o', str(root / 'oracle')], check=True, timeout=30)
        subprocess.run(['rustc', '--edition=2021', '-O', str(root / 'decoder.rs'), '-o', str(root / 'decoder')], check=True, timeout=30)
        base_sequences = [bytes([first]) for first in range(256)]
        base_sequences += [bytes([first, second]) for first in range(256) for second in range(256)]
        for encoding, language, codec, words in [
            ('EUC-KR', 'ko_KR', 'euc_kr', ['예', '아니요', '한국어']),
            ('GB2312', 'zh_CN', 'gb2312', ['是', '不是', '中文']),
            ('GBK', 'zh_CN', 'gbk', ['是', '不是', '中文']),
            ('BIG5', 'zh_TW', 'big5', ['是', '不是', '中文']),
            ('GB18030', 'zh_CN', 'gb18030', ['是', '不是', '中文']),
            ('WINDOWS-31J', 'ja_JP', 'cp932', ['はい', 'いいえ', '日本語']),
            ('CP949', 'ko_KR', 'cp949', ['예', '아니요', '한국어']),
        ]:
            locale = language + '.' + encoding
            compiled = subprocess.run(['localedef', '--no-archive', '-i', language, '-f', encoding,
                                       str(locales / locale)], capture_output=True, timeout=30)
            if compiled.returncode not in (0, 1) or not (locales / locale / 'LC_CTYPE').is_file():
                raise RuntimeError(compiled.stderr.decode(errors='replace'))
            environment = {key: value for key, value in os.environ.items()
                           if not key.startswith('LC_') and key not in ('LOCPATH', 'GCONV_PATH')}
            environment.update(LC_ALL=locale, LOCPATH=str(locales), LANGUAGE='C')
            sequences = base_sequences
            if encoding == 'GB18030':
                sequences = base_sequences + [bytes([first, second, third, fourth])
                    for first in range(0x81, 0xff) for second in range(0x30, 0x3a)
                    for third in range(0x81, 0xff) for fourth in range(0x30, 0x3a)]
                sequences += [bytes([first, second, third]) for first in range(0x81, 0xff)
                              for second in range(0x30, 0x3a) for third in range(256)]
                sequences += [prefix + bytes([third, fourth])
                              for prefix in [b'\x81\x30', b'\x90\x30', b'\xfe\x39']
                              for third in range(256) for fourth in range(256)]
            corpus = b''.join(bytes([len(value)]) + value.ljust(4, b'\0') for value in sequences)
            expected = subprocess.run([str(root / 'oracle'), locale], input=corpus, env=environment,
                                      capture_output=True, check=True, timeout=30).stdout
            command = [str(root / 'decoder'), encoding]
            if os.environ.get('RBOX_DECODER_VALGRIND') == '1':
                command = ['valgrind', '--leak-check=full', '--errors-for-leak-kinds=definite,indirect',
                           '--error-exitcode=97', '--track-fds=yes'] + command
            decoded = subprocess.run(command, input=corpus, capture_output=True, timeout=30)
            if decoded.returncode:
                raise RuntimeError(decoded.stderr.decode(errors='replace'))
            if os.environ.get('RBOX_DECODER_VALGRIND') == '1':
                # Keep the complete decoder memory report in the calling log.
                print(decoded.stderr.decode(errors='replace'), flush=True)
            actual = decoded.stdout
            assert len(expected) == len(actual) == len(sequences) * 8
            differences = [(value, struct.unpack_from('<iI', expected, index * 8),
                            struct.unpack_from('<iI', actual, index * 8))
                           for index, value in enumerate(sequences)
                           if expected[index * 8:index * 8 + 8] != actual[index * 8:index * 8 + 8]]
            if differences:
                print(f'FAIL {encoding} decoder: {len(differences)} mismatches: {differences[:20]!r}')
                return 1
            decoded_passed += len(sequences)
            print(f'{encoding} decoder: {len(sequences)} pass', flush=True)
            rng = random.Random(20260906)
            names = [b'x' + bytes([first]) for first in range(128, 256)]
            names += [b'x' + rng.choice(sequences) for _ in range(96)]
            names += [b'x' + bytes([first, second]) for first in [0xa1, 0xac, 0xb0, 0xc9, 0xd6, 0xf7, 0xfe]
                      for second in [0x40, 0x5c, 0xa1, 0xd0, 0xfe, 0xff]]
            if encoding in ('GBK', 'BIG5', 'GB18030', 'WINDOWS-31J'):
                names += [b'x' + bytes([first, second]) + suffix
                          for first in [0x81, 0xa1, 0xa4, 0xb0, 0xc9, 0xf9, 0xfe]
                          for second in [0x40, 0x5b, 0x5c, 0x5d, 0x5e, 0x60, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f]
                          for suffix in [b"'", b'\xff']]
            names += [b'x' + text.encode(codec) for text in words + ["‘value’", "\u3000", words[0] + "'y"]]
            if encoding == 'GB18030':
                names += [b'x\x81\x30' + bytes([control]) for control in [7, 8, 9, 10, 11, 12, 13]]
                names += [b'x' + text.encode(codec) for text in ['😀', '𐀀', '\U0010ffff', '\u0085', "😀'y"]]
                names += [b'x' + raw for raw in [b'\x81\x30', b'\x81\x30\x20', b'\x81\x30\x20\x30',
                                                b'\x90\x30\x81', b'\xe3\x32\x9a\x36']]
            if encoding == 'WINDOWS-31J':
                names += [b'x' + raw for raw in [b'\x87\x40', b'\xed\x40', b'\xfa\x40', b'\xfc\x4b',
                                                b'\xf0\x40', b'\xf9\xfc', b'\x85', b'\x85\x40']]
            if encoding == 'CP949':
                names += [b'x' + raw for raw in [b'\x81\x41', b'\xa0\xfe', b'\xc6\x52', b'\xc6\x53',
                                                b'\xc9', b'\xa2\xe8', b'\xfe']]
            names = sorted(set(name for name in names if b'\0' not in name and b'/' not in name))
            for name in names:
                for action in ['copy', 'missing', 'interactive', 'write-error', 'option']:
                    if action == 'option':
                        results = []
                        for binary, command in [(oracle, [b'cp']), (candidate, [os.fsencode(candidate), b'cp'])]:
                            result = subprocess.run(command + [b'--reflink=' + name], executable=binary,
                                                    env=environment, capture_output=True, timeout=10)
                            results.append((result.returncode, result.stdout, result.stderr))
                        expected, actual = results
                    else:
                        overrides = {'LC_ALL': locale, 'LOCPATH': str(locales)}
                        expected = quoting.run([os.fsencode(oracle)], name, action, overrides)
                        actual = quoting.run([os.fsencode(candidate), b'cp'], name, action, overrides)
                    ok = expected == actual
                    passed += ok
                    failed += not ok
                    if not ok:
                        print(f'FAIL {encoding} {name!r} {action}\nGNU: {expected!r}\nRbox: {actual!r}')
            replies = [text.encode(codec) + b'\n' for text in
                       ['', 'y', 'Y', 'yes', 'n', 'no', 'abc', '123', '~', '\\', *words,
                        words[0] + 'abc' + words[0], 'ｙ', 'Ｙ']]
            replies += [b'y\xff\n', b'\xffy\n', b'\xa1\n', b'y\xa1\n', b'\xc9\xa1\n',
                        b'\x8e\n', b'y\0n\n', b'x\xffy\n']
            patterns = [None, '', '^$', '$', '^[yY]$', '^' + words[0] + '$', '^[' + words[0] + 'y]',
                        '^' + words[0] + '.*' + words[0] + '$', '^[[:alpha:]]+$', '^[[:digit:]]+$',
                        '^.$', '^[^a]$', 'y', 'y|y.', 'x.*y', '^ｙ$', r'^\\$', '^~$']
            if encoding in ('GBK', 'BIG5', 'GB18030', 'WINDOWS-31J'):
                # A backslash-shaped trail must remain part of its character
                # when converting either an expression or a response.
                trail = b'\x81\x5c' if encoding != 'BIG5' else b'\xa4\x5c'
                character = trail.decode(codec)
                patterns += ['^' + character + '$', '^[' + character + 'y]$', '^' + character + '.$']
                replies += [trail + b'\n', trail + b'y\n', trail + b'\xff\n', b'y\x80\n']
            if encoding == 'GB18030':
                patterns += ['^😀$', '^[😀y]$', '^😀.*𐀀$', '^..$']
                replies += [text.encode(codec) + b'\n' for text in ['😀', '😀𐀀', '😀abc𐀀', '\U0010ffff']]
                replies += [raw + b'\n' for raw in [b'\x81\x30', b'\x81\x30\x20', b'y\x81\x30',
                                                   b'\xe3\x32\x9a\x36']]
            if encoding in ('WINDOWS-31J', 'CP949'):
                character = '①' if encoding == 'WINDOWS-31J' else '갂'
                patterns += ['^' + character + '$', '^[' + character + 'y]$', '^' + character + '.$']
                replies += [text.encode(codec) + b'\n' for text in [character, character + 'y']]
            message_file = locales / locale / 'LC_MESSAGES/SYS_LC_MESSAGES'
            original = message_file.read_bytes()
            for pattern in patterns:
                if pattern is not None:
                    category = bytearray(original)
                    struct.pack_into('=I', category, 8, len(category))
                    category.extend(pattern.encode(codec) + b'\0')
                    message_file.write_bytes(category)
                for reply in replies:
                    expected = japanese.response(oracle, reply, environment)
                    actual = japanese.response(candidate, reply, environment)
                    ok = expected == actual
                    response_passed += ok
                    response_failed += not ok
                    if not ok:
                        print(f'FAIL response {encoding} {pattern!r} {reply!r}\nGNU: {expected!r}\nRbox: {actual!r}')
            message_file.write_bytes(original)
    print(f'GNU East Asian decoding: {decoded_passed} pass; cp: {passed} pass, {failed} fail; '
          f'responses: {response_passed} pass, {response_failed} fail')
    return bool(failed or response_failed)


if __name__ == '__main__':
    raise SystemExit(main())
