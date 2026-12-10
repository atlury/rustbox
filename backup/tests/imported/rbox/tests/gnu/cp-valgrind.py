#!/usr/bin/env python3
"""Check cp heap and descriptor cleanup on successful and failing copies."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile


def main():
    binary = Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve()
    if not binary.is_file() or shutil.which("valgrind") is None:
        print("cp-valgrind: requires RBOX_PATH and valgrind")
        return 2

    cases = [
        ("source-duplicate", ["-v", "dir/sub/file", "dir/sub/./file", "out"], 0),
        ("source-parent-alias", ["-v", "dir/sub/file", "source-alias/file", "out"], 1),
        ("source-parents-duplicate", ["-v", "--parents", "dir/sub/file", "dir/sub/../sub/file", "out"], 0),
        ("parents", ["-v", "--parents", "dir/sub/file", "out"], 0),
        ("archive", ["-av", "dir", "out"], 0),
        ("physical-links", ["-rvPl", "dir", "out"], 0),
        ("overwrite", ["-rv", "dir", "existing"], 0),
        ("missing", ["missing", "out"], 1),
        ("follow-dangling", ["-rL", "dir", "out"], 1),
        ("directory-type", ["-rTs", "dir", "link-dir"], 1),
        ("same-directory", ["-rT", "--copy-contents",
                            "--keep-directory-symlink", "dir", "link-dir"], 1),
        ("same-directory-link", ["-rlT", "dir", "dir"], 0),
        ("update-links", ["-au", "--debug", "dir/sub/file", "dir/hard",
                          "dir/sub/file", "dir/hard", "out"], 0),
        ("update-repeated", ["-u", "--debug", "dir/sub/file", "dir/sub/file",
                             "dir/sub/file", "out"], 0),
        ("recursive-update", ["-ru", "--debug", "dir", "existing"], 0),
        ("recursive-no-update", ["-r", "--debug", "--update=none",
                                 "dir", "existing"], 0),
        ("readonly", ["-r", "dir", "out"], 0),
        ("readonly-parents", ["--parents", "dir/sub/file", "out"], 0),
        ("readonly-parents-missing", ["--parents", "dir/sub/missing", "out"], 1),
        ("parent-ownership", ["--parents", "--preserve=ownership",
                              "dir/sub/file", "out"], 0),
        ("directory-ownership", ["-r", "--preserve=ownership", "dir", "out"], 0),
        ("sparse-data", ["--sparse=always", "dir/sub/file", "out"], 0),
        ("null-output", ["--sparse=always", "dir/sub/file", "/dev/null"], 0),
        ("extent-data", ["--sparse=always", "dir/sub/file", "out"], 0),
        ("directory-backup", ["-Rbv", "dir", "existing"], 0),
        ("directory-cycle", ["-RLv", "dir", "out"], 1),
        ("fifo-metadata", ["-R", "--preserve=ownership", "dir/sub/file", "out"], 0),
        ("socket-metadata", ["-a", "dir/sub/file", "out"], 0),
        ("special-exists", ["-RL", "dir/sub/file", "existing/dir/sub/file"], 1),
        ("deep-directory", ["-Rp", "dir", "out"], 0),
        ("deep-directory-cycle", ["-RLp", "dir", "out"], 1),
        ("operand-directory-merge", ["-Rv", "dir", "existing/dir", "out"], 0),
        ("operand-directory-alias", ["-Rv", "--parents", "dir", "alias/dir", "out"], 1),
        ("backup-wide", ["--backup=numbered", "dir/sub/file", "existing/dir/sub/file"], 0),
        ("backup-source-alias", ["-vb", "dir/sub/file~", "dir/sub/./file"], 1),
        ("backup-name-limit", ["-vb", "dir/sub/file", "out/" + "n" * 255], 0),
        ("hard-link-replacement", ["-lfv", "dir/sub/file", "existing/dir/sub/file"], 0),
        ("symbolic-link-replacement", ["-sfv", "dir/sub/file", "replace"], 0),
        ("preserved-link-replacement", ["-av", "dir/sub/file", "dir/hard", "out"], 0),
        ("relative-link-alias", ["-sv", "dir/sub/file", "alias/new-link"], 0),
        ("regular-trailing-destination", ["--debug", "dir/sub/file", "out/new/"], 1),
        ("regular-dangling-destination", ["--debug", "dir/sub/file", "dangling"], 1),
        ("regular-force-loop", ["-fv", "dir/sub/file", "loop"], 0),
        ("symlink-attributes-existing", ["-a", "--attributes-only", "dir/link", "existing/dir/link"], 1),
        ("symlink-update-existing", ["-Puv", "--attributes-only", "--preserve=timestamps,links",
                                      "dir/link", "existing/dir/link"], 0),
        ("symbolic-link-owner", ["-sv", "--preserve=all", "dir/sub/file", "link-copy"], 0),
        ("interactive-yes", ["-iv", "dir/sub/file", "existing/dir/sub/file"], 0),
        ("interactive-input-directory", ["-iv", "dir/sub/file", "existing/dir/sub/file"], 1),
        ("interactive-target-directory", ["-iv", "dir/sub/file", "dir/hard", "out"], 1),
        ("output-full", ["-Rv", "dir", "out"], 1),
        ("output-skip-full", ["--debug", "--update=none", "dir/sub/file", "existing/dir/sub/file"], 1),
        ("output-input-error", ["-i", "--debug", "dir/sub/file", "existing/dir/sub/file"], 1),
        ("warning-file-full", ["-R", "dir/sub/file", "dir/sub/file", "dir/hard", "out"], 1),
        ("warning-directory-full", ["-R", "dir", "dir", "out"], 1),
        ("warning-link-full", ["-RH", "dir/link", "dir/link", "dir/hard", "out"], 1),
        ("help-markup", ["--help"], 0),
        ("help-plain", ["--help"], 0),
        ("output-help-full", ["--help"], 1),
        ("interactive-french", ["-i", "dir/sub/file", "existing/dir/sub/file"], 0),
        ("interactive-swedish", ["-i", "dir/sub/file", "existing/dir/sub/file"], 0),
        ("interactive-japanese", ["-i", "dir/sub/file", "existing/dir/sub/file"], 0),
        ("interactive-french-repeated", ["-i", "dir/sub/file", "dir/hard", "out"], 1),
        ("interactive-swedish-repeated", ["-i", "dir/sub/file", "dir/hard", "out"], 1),
        ("interactive-japanese-repeated", ["-i", "dir/sub/file", "dir/hard", "out"], 1),
        ("quoted-utf8-invalid", ["-v", "dir/é\udcff", "out"], 0),
        ("quoted-utf8-control", ["-v", "dir/a\u0085'b", "out"], 0),
        ("quoted-iso-byte", ["-v", "dir/\udce9", "out"], 0),
        ('quoted-gb18030', ["-v", 'dir/\udc949\udcfc6', "out"], 0),
        ('quoted-gb18030-incomplete', ["-v", 'dir/\udc810\x07', "out"], 0),
        ("interactive-gb18030", ["-i", "dir/sub/file", "existing/dir/sub/file"], 0),
        ('quoted-cp932', ["-v", 'dir/\udcf0@', "out"], 0),
        ('quoted-cp949', ["-v", 'dir/\udc81A', "out"], 0),
        ("interactive-cp932", ["-i", "dir/sub/file", "existing/dir/sub/file"], 0),
        ("interactive-cp949", ["-i", "dir/sub/file", "existing/dir/sub/file"], 0),
        ("quoted-gbk", ["-v", "dir/\udc81\\'", "out"], 0),
        ("quoted-big5", ["-v", "dir/\udca4\\'", "out"], 0),
        ("interactive-gbk", ["-i", "dir/sub/file", "existing/dir/sub/file"], 0),
        ("interactive-big5", ["-i", "dir/sub/file", "existing/dir/sub/file"], 0),
        ("quoted-euc-kr", ["-v", "dir/\udcb0\udca1", "out"], 0),
        ("quoted-gb2312", ["-v", "dir/\udcd6\udcd0", "out"], 0),
        ("interactive-euc-kr", ["-i", "dir/sub/file", "existing/dir/sub/file"], 0),
        ("interactive-gb2312", ["-i", "dir/sub/file", "existing/dir/sub/file"], 0),
        ("quoted-euc-jp", ["-v", "dir/\udca4\udca2", "out"], 0),
        ("quoted-shift-jis", ["-v", "dir/\udc82\udca0", "out"], 0),
        ("interactive-euc-jp", ["-i", "dir/sub/file", "existing/dir/sub/file"], 0),
        ("interactive-shift-jis", ["-i", "dir/sub/file", "existing/dir/sub/file"], 0),
        ("interactive-utf8-invalid", ["-i", "--debug", "dir/sub/file", "existing/dir/sub/file"], 0),
        ("interactive-utf8-incomplete", ["-i", "--debug", "dir/sub/file", "existing/dir/sub/file"], 0),
        ("option-utf8-quote", ["--reflink=‘value’"], 1),
        ("option-iso-byte", ["--preserve=\udce9"], 1),
        ("option-ambiguous", ["--update=n"], 1),
        ("option-backup-empty", ["--backup=", "dir/sub/file", "existing/dir/sub/file"], 0),
    ]
    passed = 0
    for name, arguments, expected in cases:
        with tempfile.TemporaryDirectory(prefix="rbox-cp-valgrind-") as work:
            root = Path(work)
            for directory in ["dir/sub", "out", "existing/dir/sub"]:
                (root / directory).mkdir(parents=True, exist_ok=True)
            (root / "dir/sub/file").write_bytes(b"content\0" * 131072)
            if name == "source-parent-alias":
                (root / "source-alias").symlink_to("dir/sub")
            if name.startswith("quoted-"):
                (root / arguments[1]).write_bytes(b"quoted content")
            if name == "sparse-data":
                (root / "dir/sub/file").write_bytes(
                    b"a" * 512 + bytes(196608) + b"z" * 512 + bytes(131072))
            if name == "extent-data":
                with (root / "dir/sub/file").open("wb") as source:
                    source.truncate(262144)
                    source.seek(65536)
                    source.write(b"extent data")
            (root / "existing/dir/sub/file").write_bytes(b"old")
            if name == "backup-wide":
                (root / ("existing/dir/sub/file.~" + "9" * 30 + "~")).write_bytes(b"saved backup")
            elif name == "backup-source-alias":
                (root / "dir/sub/file~").write_bytes(b"backup source")
            elif name == "backup-name-limit":
                (root / ("out/" + "n" * 255)).write_bytes(b"old long name")
            elif name == "symbolic-link-replacement":
                (root / "replace").write_bytes(b"old link replacement")
            elif name == "preserved-link-replacement":
                (root / "out/file").write_bytes(b"old first link")
                (root / "out/hard").write_bytes(b"old second link")
            (root / "dir/link").symlink_to("sub/file")
            if name in ("symlink-attributes-existing", "symlink-update-existing"):
                (root / "existing/dir/link").symlink_to("sub/file")
                os.utime(root / "existing/dir/link", ns=(946684800123456789, 978307200987654321),
                         follow_symlinks=False)
            (root / "dir/dangling").symlink_to("missing")
            (root / "link-dir").symlink_to("dir")
            if name == "regular-dangling-destination":
                (root / "dangling").symlink_to("absent")
            elif name == "regular-force-loop":
                (root / "loop").symlink_to("loop")
            if name in ("operand-directory-alias", "relative-link-alias"):
                (root / "alias").symlink_to(".")
            if name == "directory-backup":
                (root / "existing/dir/sub/file").unlink()
                (root / "existing/dir/sub").rmdir()
                (root / "existing/dir/sub").write_bytes(b"old directory replacement")
            if name == "directory-cycle":
                (root / "dir/sub/parent").symlink_to("..")
            os.link(root / "dir/sub/file", root / "dir/hard")
            if name in ("fifo-metadata", "socket-metadata", "special-exists"):
                (root / "dir/sub/file").unlink()
                if name == "socket-metadata":
                    with socket.socket(socket.AF_UNIX) as endpoint:
                        endpoint.bind(str(root / "dir/sub/file"))
                else:
                    os.mkfifo(root / "dir/sub/file")
                (root / "dir/sub/file").chmod(0o6751)
            if name.startswith("deep-directory"):
                nested = root / "dir/deep"
                directories = []
                for _ in range(64):
                    nested.mkdir()
                    directories.append(nested)
                    nested = nested / "d"
                (directories[-1] / "file").write_bytes(b"deep frame cleanup\n")
                if name.endswith("cycle"):
                    (directories[-1] / "cycle").symlink_to(".")
                for directory in reversed(directories):
                    directory.chmod(0o555)
            if name.startswith("readonly"):
                (root / "dir/sub").chmod(0o555)
                (root / "dir").chmod(0o555)
            log = root / "valgrind.log"
            input_descriptor = None
            localized = {"interactive-french": ("fr_FR.UTF-8", b"oui\nunused\n"),
                         "interactive-swedish": ("sv_SE.UTF-8", b"ja\nunused\n"),
                         "interactive-japanese": ("ja_JP.UTF-8", "はい\nunused\n".encode()),
                         "interactive-gb18030": ("zh_CN.GB18030", b"y\x81\x30\n"),
                         "interactive-cp932": ("ja_JP.WINDOWS-31J", "はい\n".encode("cp932")),
                         "interactive-cp949": ("ko_KR.CP949", "예\n".encode("cp949")),
                         "interactive-gbk": ("zh_CN.GBK", "是\n".encode("gbk")),
                         "interactive-big5": ("zh_TW.BIG5", "是\n".encode("big5")),
                         "interactive-euc-kr": ("ko_KR.EUC-KR", "예\n".encode("euc_kr")),
                         "interactive-gb2312": ("zh_CN.GB2312", "是\n".encode("gb2312")),
                         "interactive-euc-jp": ("ja_JP.EUC-JP", "はい\n".encode("euc_jp")),
                         "interactive-shift-jis": ("ja_JP.SHIFT_JIS", "はい\n".encode("shift_jis")),
                         "interactive-utf8-invalid": ("C.UTF-8", b"y\xff\n"),
                         "interactive-utf8-incomplete": ("C.UTF-8", b"y\xe2\x82\n")}
            localized.update({name + "-repeated": (language, response.split(b"\n")[0] + b"\nn\n")
                              for name, (language, response) in list(localized.items())})
            if name.endswith("-repeated") and name in localized:
                (root / "out/file").write_bytes(b"old first")
                (root / "out/hard").write_bytes(b"old second")
            if name == "interactive-yes" or name in localized:
                response = localized[name][1] if name in localized else b"y\nunused\n"
                (root / "response").write_bytes(response)
                input_descriptor = os.open(root / "response", os.O_RDONLY)
            elif name.startswith("interactive-") or name == "output-input-error":
                input_descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
                if name == "interactive-target-directory":
                    (root / "out/file").write_bytes(b"previous data")
            output_descriptor = os.open("/dev/full", os.O_WRONLY) if name.startswith("output-") else None
            error_descriptor = os.open("/dev/full", os.O_WRONLY) if name.startswith("warning-") else None
            environment = {**os.environ, "LC_ALL": "C", "TZ": "UTC0"}
            if name in localized:
                environment.update(LC_ALL=localized[name][0], LANGUAGE="C")
            if name.startswith("quoted-"):
                environment.update(LC_ALL="sv_SE.ISO-8859-1" if name == "quoted-iso-byte" else "C.UTF-8",
                                   LANGUAGE="C")
            if name.startswith("option-"):
                environment.update(LC_ALL="sv_SE.ISO-8859-1" if name == "option-iso-byte" else "C.UTF-8",
                                   LANGUAGE="C", VERSION_CONTROL="")
            encodings = {"euc-jp": ("ja_JP", "EUC-JP"), "shift-jis": ("ja_JP", "SHIFT_JIS"),
                         "gb18030": ("zh_CN", "GB18030"),
                         "cp932": ("ja_JP", "WINDOWS-31J"), "cp949": ("ko_KR", "CP949"),
                         "gbk": ("zh_CN", "GBK"), "big5": ("zh_TW", "BIG5"),
                         "euc-kr": ("ko_KR", "EUC-KR"), "gb2312": ("zh_CN", "GB2312")}
            generated = {prefix + encoding: profile for prefix in ("quoted-", "interactive-")
                         for encoding, profile in encodings.items()}
            generated["quoted-gb18030-incomplete"] = ("zh_CN", "GB18030")
            if name in generated:
                locale_root = root / "locales"
                locale_root.mkdir()
                language, encoding = generated[name]
                locale = language + "." + encoding
                compiled = subprocess.run(["localedef", "--no-archive", "-i", language, "-f", encoding,
                                           str(locale_root / locale)], capture_output=True, timeout=30)
                assert compiled.returncode in (0, 1) and (locale_root / locale / "LC_CTYPE").is_file(), compiled
                environment.update(LC_ALL=locale, LOCPATH=str(locale_root), LANGUAGE="C")
            if name in ("help-markup", "output-help-full"):
                environment["TERM"] = "xterm"
            elif name == "help-plain":
                environment["TERM"] = "dumb"
            result = subprocess.run(
                ["valgrind", "--leak-check=full", "--show-leak-kinds=all",
                 "--errors-for-leak-kinds=all", "--error-exitcode=97",
                 "--track-fds=yes", f"--log-file={log}",
                 str(binary), "cp", *arguments],
                cwd=root, stdin=input_descriptor if input_descriptor is not None else subprocess.DEVNULL,
                stdout=output_descriptor if output_descriptor is not None else subprocess.PIPE,
                stderr=error_descriptor if error_descriptor is not None else subprocess.PIPE,
                env=environment, timeout=45,
            )
            if input_descriptor is not None:
                os.close(input_descriptor)
            if output_descriptor is not None:
                os.close(output_descriptor)
            if error_descriptor is not None:
                os.close(error_descriptor)
            report = log.read_text()
            # Successful stream finalization closes all standard descriptors.
            # GNU close_stdout exits before closing stderr on a stdout error.
            # Older versions label the same descriptors "std".
            clean = (
                "ERROR SUMMARY: 0 errors" in report
                and "in use at exit: 0 bytes in 0 blocks" in report
                and re.search(r"FILE DESCRIPTORS: " + ("1 open \\(1" if name.startswith("output-")
                              else "0 open \\(0") + r" (?:inherited|std)\)", report)
            )
            ok = result.returncode == expected and bool(clean)
            if name.endswith("-repeated") and name in localized:
                ok = ok and (root / "out/file").read_bytes() == (root / "dir/sub/file").read_bytes()
                ok = ok and (root / "out/hard").read_bytes() == b"old second"
            print(f"{'PASS' if ok else 'FAIL'} {name}: exit={result.returncode}", flush=True)
            if not ok:
                print((result.stderr or b"").decode(errors="replace"))
                print(report)
            passed += ok
    print(f"Rbox cp Valgrind: {passed} pass, {len(cases) - passed} fail")
    return 0 if passed == len(cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
