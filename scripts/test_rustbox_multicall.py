#!/usr/bin/env python3
"""Compare every integrated applet's help/version surface to its verified oracle."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from pathlib import Path


def invoke(
    argv: list[str], *, executable: Path | None = None,
    extra_environment: dict[str, str] | None = None,
) -> dict[str, object]:
    environment = {
        "LC_ALL": "C", "LANG": "C", "PATH": "/usr/bin:/bin", "TERM": "dumb",
    }
    if extra_environment:
        environment.update(extra_environment)
    try:
        process = subprocess.run(
            argv,
            executable=str(executable) if executable else None,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=15,
            env=environment,
        )
        return {
            "status": process.returncode,
            "stdout": process.stdout,
            "stderr": process.stderr,
        }
    except subprocess.TimeoutExpired as error:
        return {
            "timeout": True,
            "stdout": error.stdout or b"",
            "stderr": error.stderr or b"",
        }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repository", type=Path, required=True)
    parser.add_argument("--coreutils-build", type=Path, required=True)
    parser.add_argument("--util-linux-build", type=Path, required=True)
    parser.add_argument("--m4-oracle", type=Path, required=True)
    parser.add_argument("--pkgconf-oracle-dir", type=Path, required=True)
    parser.add_argument("--file-oracle", type=Path, required=True)
    parser.add_argument("--patch-oracle", type=Path, required=True)
    parser.add_argument("--sed-oracle", type=Path, required=True)
    parser.add_argument("--diffutils-oracle-dir", type=Path, required=True)
    parser.add_argument("--grep-oracle", type=Path, required=True)
    parser.add_argument("--gawk-oracle", type=Path, required=True)
    parser.add_argument("--bc-oracle-dir", type=Path, required=True)
    parser.add_argument("--attr-oracle-dir", type=Path, required=True)
    parser.add_argument("--acl-oracle-dir", type=Path, required=True)
    parser.add_argument("--lz4-oracle-dir", type=Path, required=True)
    parser.add_argument("--less-oracle-dir", type=Path, required=True)
    parser.add_argument("--gzip-oracle-dir", type=Path, required=True)
    parser.add_argument("--xz-oracle-dir", type=Path, required=True)
    parser.add_argument("--zstd-oracle-dir", type=Path, required=True)
    parser.add_argument("--tar-oracle-root", type=Path, required=True)
    parser.add_argument("--ncurses-oracle-root", type=Path, required=True)
    parser.add_argument("--findutils-oracle-root", type=Path, required=True)
    parser.add_argument("--flex-oracle", type=Path, required=True)
    parser.add_argument("--bison-oracle-root", type=Path, required=True)
    parser.add_argument("--curl-oracle", type=Path, required=True)
    parser.add_argument("--curl-config-oracle", type=Path, required=True)
    parser.add_argument("--inetutils-oracle-root", type=Path, required=True)
    parser.add_argument("--kmod-oracle-root", type=Path, required=True)
    parser.add_argument("--procps-oracle-root", type=Path, required=True)
    parser.add_argument("--procps-oracle-library", type=Path, required=True)
    parser.add_argument("--shadow-oracle-root", type=Path, required=True)
    parser.add_argument("--rustbox", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    repository = args.repository.resolve()
    rustbox = args.rustbox.resolve()
    core_oracle = args.coreutils_build.resolve() / "src/coreutils"
    util_build = args.util_linux_build.resolve()
    m4_oracle = args.m4_oracle.resolve()
    pkgconf_oracle_dir = args.pkgconf_oracle_dir.resolve()
    file_oracle = args.file_oracle.resolve()
    patch_oracle = args.patch_oracle.resolve()
    sed_oracle = args.sed_oracle.resolve()
    diffutils_oracle_dir = args.diffutils_oracle_dir.resolve()
    grep_oracle = args.grep_oracle.resolve()
    gawk_oracle = args.gawk_oracle.resolve()
    gawkbug_oracle = gawk_oracle.parent / "gawkbug"
    bc_oracle_dir = args.bc_oracle_dir.resolve()
    attr_oracle_dir = args.attr_oracle_dir.resolve()
    acl_oracle_dir = args.acl_oracle_dir.resolve()
    lz4_oracle_dir = args.lz4_oracle_dir.resolve()
    less_oracle_dir = args.less_oracle_dir.resolve()
    gzip_oracle_dir = args.gzip_oracle_dir.resolve()
    xz_oracle_dir = args.xz_oracle_dir.resolve()
    zstd_oracle_dir = args.zstd_oracle_dir.resolve()
    tar_oracle_root = args.tar_oracle_root.resolve()
    ncurses_oracle_root = args.ncurses_oracle_root.resolve()
    findutils_oracle_root = args.findutils_oracle_root.resolve()
    flex_oracle = args.flex_oracle.resolve()
    bison_oracle_root = args.bison_oracle_root.resolve()
    curl_oracle = args.curl_oracle.resolve()
    curl_config_oracle = args.curl_config_oracle.resolve()
    inetutils_oracle_root = args.inetutils_oracle_root.resolve()
    kmod_oracle_root = args.kmod_oracle_root.resolve()
    procps_oracle_root = args.procps_oracle_root.resolve()
    procps_oracle_library = args.procps_oracle_library.resolve()
    shadow_oracle_root = args.shadow_oracle_root.resolve()
    failures: list[dict[str, object]] = []
    cases = 0

    core_names = ["true", "false"]
    for path in sorted((repository / "batches").glob("coreutils-small-*.json")):
        core_names.extend(json.loads(path.read_text(encoding="utf-8"))["applets"])
    core_names = sorted(set(core_names) - {"chcon", "runcon"})
    if len(core_names) != 106:
        raise RuntimeError(f"expected 106 no-security Coreutils applets, found {len(core_names)}")
    for name in core_names:
        for option in ("--help", "--version"):
            cases += 1
            oracle = invoke([name, option], executable=core_oracle)
            actual = invoke([str(rustbox), name, option])
            if oracle != actual:
                failures.append({"suite": "coreutils", "applet": name, "option": option, "oracle": oracle, "actual": actual})

    util_names: list[tuple[str, str]] = []
    for path in sorted((repository / "batches").glob("util-linux-small-*.json")):
        manifest = json.loads(path.read_text(encoding="utf-8"))
        suffix = str(manifest["name"]).removeprefix("util-linux-small-")
        hybrid = util_build / f"rustbox-util-linux-small-{suffix}"
        batch_names: list[tuple[str, str]] = []
        for name in manifest["applets"]:
            if name == "lastlog2":
                continue
            dispatch_name = "util-linux-kill" if name == "kill" else name
            batch_names.append((name, dispatch_name))
        util_names.extend(batch_names)
        if not hybrid.is_file():
            raise RuntimeError(f"missing verified util-linux hybrid: {hybrid}")
        for name, dispatch_name in batch_names:
            for option in ("--help", "--version"):
                cases += 1
                oracle = invoke([str(hybrid), name, option])
                actual = invoke([str(rustbox), dispatch_name, option])
                if oracle != actual:
                    failures.append({"suite": "util-linux", "applet": name, "dispatch_name": dispatch_name, "option": option, "oracle": oracle, "actual": actual})
    if len(util_names) != 154:
        raise RuntimeError(f"expected 154 non-SQLite util-linux public names, found {len(util_names)}")
    if invoke([str(rustbox), "lastlog2"])["status"] != 127:
        failures.append({"suite": "util-linux", "applet": "lastlog2", "option": "excluded"})

    for option in ("--help", "--version"):
        cases += 1
        oracle = invoke(["m4", option], executable=m4_oracle)
        actual = invoke([str(rustbox), "m4", option])
        if oracle != actual:
            failures.append({"suite": "m4", "applet": "m4", "option": option, "oracle": oracle, "actual": actual})

    pkgconf_names = ["pkgconf", "pkg-config", "bomtool", "pccritic", "spdxtool"]
    for name in pkgconf_names:
        oracle_name = "pkgconf" if name == "pkg-config" else name
        oracle_binary = pkgconf_oracle_dir / oracle_name
        for option in ("--help", "--version"):
            cases += 1
            oracle = invoke([name, option], executable=oracle_binary)
            actual = invoke([str(rustbox), name, option])
            if oracle != actual:
                failures.append({"suite": "pkgconf", "applet": name, "option": option, "oracle": oracle, "actual": actual})

    for option in ("--help", "--version"):
        cases += 1
        oracle = invoke(["file", option], executable=file_oracle)
        actual = invoke([str(rustbox), "file", option])
        if oracle != actual:
            failures.append({"suite": "file", "applet": "file", "option": option, "oracle": oracle, "actual": actual})

    for option in ("--help", "--version"):
        cases += 1
        oracle = invoke(["patch", option], executable=patch_oracle)
        actual = invoke([str(rustbox), "patch", option])
        if oracle != actual:
            failures.append({"suite": "patch", "applet": "patch", "option": option, "oracle": oracle, "actual": actual})

    for option in ("--help", "--version"):
        cases += 1
        oracle = invoke(["sed", option], executable=sed_oracle)
        actual = invoke([str(rustbox), "sed", option])
        if oracle != actual:
            failures.append({"suite": "sed", "applet": "sed", "option": option, "oracle": oracle, "actual": actual})

    diffutils_names = ["cmp", "diff", "diff3", "sdiff"]
    for name in diffutils_names:
        for option in ("--help", "--version"):
            cases += 1
            oracle = invoke([name, option], executable=diffutils_oracle_dir / name)
            actual = invoke([str(rustbox), name, option])
            if oracle != actual:
                failures.append({"suite": "diffutils", "applet": name, "option": option, "oracle": oracle, "actual": actual})

    grep_names = {"grep": None, "egrep": "-E", "fgrep": "-F"}
    for name, matcher in grep_names.items():
        for option in ("--help", "--version"):
            cases += 1
            arguments = ["grep", *([matcher] if matcher else []), option]
            oracle = invoke(arguments, executable=grep_oracle)
            if matcher:
                oracle["stderr"] = (
                    f"{name}: warning: {name} is obsolescent; using grep {matcher}\n".encode()
                    + oracle["stderr"]
                )
            actual = invoke([str(rustbox), name, option])
            if oracle != actual:
                failures.append({"suite": "grep", "applet": name, "option": option, "oracle": oracle, "actual": actual})

    gawk_names = ["gawk", "awk"]
    for name in gawk_names:
        for option in ("--help", "--version"):
            cases += 1
            oracle = invoke([name, option], executable=gawk_oracle)
            actual = invoke([str(rustbox), name, option])
            if oracle != actual:
                failures.append({"suite": "gawk", "applet": name, "option": option,
                                 "oracle": oracle, "actual": actual})
        cases += 1
        program = 'BEGIN { printf "%s:%d\\n", ARGV[0], 6 * 7 }'
        oracle = invoke([name, program], executable=gawk_oracle)
        actual = invoke([str(rustbox), name, program])
        if oracle != actual:
            failures.append({"suite": "gawk", "applet": name, "option": "program",
                             "oracle": oracle, "actual": actual})
        cases += 1
        direct = invoke([name, program], executable=rustbox)
        if oracle != direct:
            failures.append({"suite": "gawk", "applet": name,
                             "option": "direct-invocation", "oracle": oracle,
                             "actual": direct})

    for option in ("--help", "--version", "--definitely-invalid"):
        cases += 1
        oracle = invoke(["gawkbug", option], executable=gawkbug_oracle)
        for stream in ("stdout", "stderr"):
            oracle[stream] = oracle[stream].replace(
                str(gawkbug_oracle).encode(), b"gawkbug"
            )
        actual = invoke([str(rustbox), "gawkbug", option])
        if oracle != actual:
            failures.append({"suite": "gawk", "applet": "gawkbug", "option": option,
                             "oracle": oracle, "actual": actual})
    cases += 1
    oracle = invoke(["gawkbug", "--help"], executable=gawkbug_oracle)
    oracle["stdout"] = oracle["stdout"].replace(
        str(gawkbug_oracle).encode(), b"gawkbug"
    )
    direct = invoke(["gawkbug", "--help"], executable=rustbox)
    if oracle != direct:
        failures.append({"suite": "gawk", "applet": "gawkbug",
                         "option": "direct-invocation", "oracle": oracle,
                         "actual": direct})

    bc_names = ["bc", "dc"]
    for name in bc_names:
        oracle_binary = bc_oracle_dir / name / name
        for option in ("--help", "--version"):
            cases += 1
            oracle = invoke([name, option], executable=oracle_binary)
            actual = invoke([str(rustbox), name, option])
            if oracle != actual:
                failures.append({"suite": "bc", "applet": name, "option": option, "oracle": oracle, "actual": actual})

    attr_names = ["attr", "getfattr", "setfattr"]
    for name in attr_names:
        oracle_binary = attr_oracle_dir / name
        for option in ("--help", "--version"):
            cases += 1
            oracle = invoke([name, option], executable=oracle_binary)
            actual = invoke([str(rustbox), name, option])
            if oracle != actual:
                failures.append({"suite": "attr", "applet": name, "option": option, "oracle": oracle, "actual": actual})

    acl_names = ["chacl", "getfacl", "setfacl"]
    for name in acl_names:
        oracle_binary = acl_oracle_dir / name
        for option in ("--help", "--version"):
            cases += 1
            oracle = invoke([name, option], executable=oracle_binary)
            actual = invoke([str(rustbox), name, option])
            if oracle != actual:
                failures.append({"suite": "acl", "applet": name, "option": option, "oracle": oracle, "actual": actual})

    lz4_names = ["lz4", "lz4c", "lz4cat", "unlz4"]
    for name in lz4_names:
        for option in ("--help", "--version"):
            cases += 1
            oracle = invoke([name, option], executable=lz4_oracle_dir / name)
            actual = invoke([str(rustbox), name, option])
            if oracle != actual:
                failures.append({"suite": "lz4", "applet": name, "option": option, "oracle": oracle, "actual": actual})

    less_names = ["less", "lessecho"]
    for name in less_names:
        for option in ("--help", "--version"):
            cases += 1
            oracle = invoke([name, option], executable=less_oracle_dir / name)
            actual = invoke([str(rustbox), name, option])
            if oracle != actual:
                failures.append({"suite": "less", "applet": name, "option": option, "oracle": oracle, "actual": actual})

    gzip_names = ["gzip", "gunzip", "zcat", "uncompress", "zcmp", "zdiff", "zforce",
                  "zgrep", "zegrep", "zfgrep", "zless", "zmore", "znew", "gzexe"]
    for name in gzip_names:
        for option in ("--help", "--version"):
            cases += 1
            if name in {"zegrep", "zfgrep"}:
                matcher = "-E" if name == "zegrep" else "-F"
                oracle = invoke(
                    ["zgrep", matcher, option], executable=gzip_oracle_dir / "zgrep"
                )
            else:
                oracle = invoke([name, option], executable=gzip_oracle_dir / name)
            if option == "--help" and name != "gzip":
                help_name = "zgrep" if name in {"zegrep", "zfgrep"} else name
                oracle["stdout"] = oracle["stdout"].replace(
                    f"Usage: {gzip_oracle_dir / help_name} ".encode(),
                    f"Usage: {help_name} ".encode(),
                    1,
                )
            actual = invoke([str(rustbox), name, option])
            if oracle != actual:
                failures.append({"suite": "gzip", "applet": name, "option": option, "oracle": oracle, "actual": actual})

    xz_names = [
        "xz", "unxz", "xzcat", "lzma", "unlzma", "lzcat", "xzdec",
        "lzmadec", "lzmainfo", "xzdiff", "xzcmp", "xzegrep", "xzfgrep",
        "xzgrep", "xzless", "xzmore", "lzdiff", "lzcmp", "lzgrep",
        "lzegrep", "lzfgrep", "lzmore", "lzless",
    ]
    xz_scripts = set(xz_names[9:])
    for name in xz_names:
        for option in ("--help", "--version"):
            cases += 1
            oracle = invoke([name, option], executable=xz_oracle_dir / name)
            if option == "--help" and name in xz_scripts:
                oracle["stdout"] = oracle["stdout"].replace(
                    f"Usage: {xz_oracle_dir / name} ".encode(),
                    f"Usage: {name} ".encode(),
                    1,
                )
            actual = invoke([str(rustbox), name, option])
            if oracle != actual:
                failures.append({"suite": "xz", "applet": name, "option": option,
                                 "oracle": oracle, "actual": actual})

    zstd_names = ["zstd", "zstdmt", "unzstd", "zstdcat", "zstdgrep", "zstdless"]
    for name in zstd_names:
        for option in ("--help", "--version"):
            cases += 1
            if name == "zstdless":
                oracle = invoke(["less", option], executable=less_oracle_dir / "less")
            else:
                oracle_binary = (
                    zstd_oracle_dir / name
                    if name in {"zstdgrep", "zstdless"}
                    else zstd_oracle_dir / "zstd"
                )
                oracle = invoke([name, option], executable=oracle_binary)
            actual = invoke([str(rustbox), name, option])
            if oracle != actual:
                failures.append({"suite": "zstd", "applet": name, "option": option,
                                 "oracle": oracle, "actual": actual})

    tar_names = {
        "tar": tar_oracle_root / "usr/bin/tar",
        "rmt": tar_oracle_root / "usr/libexec/rmt",
    }
    for name, oracle_binary in tar_names.items():
        for option in ("--help", "--version"):
            cases += 1
            oracle = invoke([name, option], executable=oracle_binary)
            actual = invoke([str(rustbox), name, option])
            if oracle != actual:
                failures.append({"suite": "tar", "applet": name, "option": option,
                                 "oracle": oracle, "actual": actual})

    ncurses_names = [
        "captoinfo", "clear", "infocmp", "infotocap", "reset", "tabs",
        "tic", "toe", "tput", "tset",
    ]
    for name in ncurses_names:
        cases += 1
        oracle = invoke(
            [name, "-V"], executable=ncurses_oracle_root / "usr/bin" / name,
            extra_environment={"LD_LIBRARY_PATH": str(ncurses_oracle_root / "usr/lib")},
        )
        actual = invoke([str(rustbox), name, "-V"])
        if oracle != actual:
            failures.append({"suite": "ncurses", "applet": name, "option": "-V",
                             "oracle": oracle, "actual": actual})
    for option in ("--help", "--version"):
        cases += 1
        oracle = invoke(
            ["ncursesw6-config", option],
            executable=ncurses_oracle_root / "usr/bin/ncursesw6-config",
        )
        actual = invoke([str(rustbox), "ncursesw6-config", option])
        if oracle != actual:
            failures.append({
                "suite": "ncurses",
                "applet": "ncursesw6-config",
                "option": option,
                "oracle": oracle,
                "actual": actual,
            })

    findutils_names = {
        "find": findutils_oracle_root / "find/find",
        "xargs": findutils_oracle_root / "xargs/xargs",
        "locate": findutils_oracle_root / "locate/locate",
        "updatedb": findutils_oracle_root / "locate/updatedb",
    }
    for name, oracle_binary in findutils_names.items():
        for option in ("--help", "--version"):
            cases += 1
            oracle = invoke([name, option], executable=oracle_binary)
            if name == "updatedb" and option == "--help":
                oracle["stdout"] = oracle["stdout"].replace(
                    f"Usage: {oracle_binary} ".encode(), b"Usage: updatedb ", 1
                )
            actual = invoke([str(rustbox), name, option])
            if oracle != actual:
                failures.append({"suite": "findutils", "applet": name,
                                 "option": option, "oracle": oracle, "actual": actual})

    flex_names = ["flex", "flex++", "lex"]
    for name in flex_names:
        for option in ("--help", "--version"):
            cases += 1
            arguments = [name, option] if name != "lex" else [name, "-l", option]
            oracle = invoke(arguments, executable=flex_oracle)
            actual = invoke([str(rustbox), name, option])
            if oracle != actual:
                failures.append({"suite": "flex", "applet": name,
                                 "option": option, "oracle": oracle, "actual": actual})

    bison_names = ["bison", "yacc"]
    for name in bison_names:
        for option in ("--help", "--version"):
            cases += 1
            oracle = invoke([name, option], executable=bison_oracle_root / name)
            actual = invoke([str(rustbox), name, option])
            if oracle != actual:
                failures.append({"suite": "bison", "applet": name,
                                 "option": option, "oracle": oracle, "actual": actual})

    curl_names = {
        "curl": curl_oracle,
        "curl-config": curl_config_oracle,
    }
    for name, oracle_binary in curl_names.items():
        for option in ("--help", "--version"):
            cases += 1
            oracle = invoke([name, option], executable=oracle_binary)
            actual = invoke([str(rustbox), name, option])
            if oracle != actual:
                failures.append({"suite": "curl", "applet": name,
                                 "option": option, "oracle": oracle,
                                 "actual": actual})

    inetutils_names = {
        "dnsdomainname": "src/dnsdomainname",
        "ftp": "ftp/ftp",
        "ftpd": "ftpd/ftpd",
        "hostname": "src/hostname",
        "ifconfig": "ifconfig/ifconfig",
        "inetd": "src/inetd",
        "logger": "src/logger",
        "ping": "ping/ping",
        "ping6": "ping/ping6",
        "rcp": "src/rcp",
        "rexec": "src/rexec",
        "rexecd": "src/rexecd",
        "rlogin": "src/rlogin",
        "rlogind": "src/rlogind",
        "rsh": "src/rsh",
        "rshd": "src/rshd",
        "syslogd": "src/syslogd",
        "talk": "talk/talk",
        "talkd": "talkd/talkd",
        "telnet": "telnet/telnet",
        "telnetd": "telnetd/telnetd",
        "tftp": "src/tftp",
        "tftpd": "src/tftpd",
        "traceroute": "src/traceroute",
        "uucpd": "src/uucpd",
        "whois": "whois/whois",
    }
    for name, relative in inetutils_names.items():
        dispatch_name = f"inetutils-{name}" if name in {"hostname", "logger"} else name
        oracle_binary = inetutils_oracle_root / relative
        for option in ("--help", "--version"):
            cases += 1
            oracle = invoke([name, option], executable=oracle_binary)
            actual = invoke([str(rustbox), dispatch_name, option])
            if oracle != actual:
                failures.append({"suite": "inetutils", "applet": name,
                                 "dispatch_name": dispatch_name, "option": option,
                                 "oracle": oracle, "actual": actual})

    kmod_names = ("kmod", "depmod", "insmod", "lsmod", "modinfo", "modprobe", "rmmod")
    for name in kmod_names:
        for option in ("--help", "--version"):
            cases += 1
            oracle = invoke([name, option], executable=kmod_oracle_root / name)
            actual = invoke([str(rustbox), name, option])
            if oracle != actual:
                failures.append({"suite": "kmod", "applet": name,
                                 "option": option, "oracle": oracle, "actual": actual})

    procps_names = (
        "free", "hugetop", "kill", "pgrep", "pidof", "pidwait", "pkill",
        "pmap", "ps", "pwdx", "skill", "slabtop", "snice", "sysctl",
        "tload", "top", "uptime", "vmstat", "w", "watch",
    )
    for name in procps_names:
        dispatch_name = f"procps-{name}" if name in {"kill", "uptime"} else name
        for option in ("--help", "--version"):
            cases += 1
            oracle = invoke(
                [name, option], executable=procps_oracle_root / name,
                extra_environment={"LD_LIBRARY_PATH": str(procps_oracle_library)},
            )
            actual = invoke([str(rustbox), dispatch_name, option])
            if oracle != actual:
                failures.append({"suite": "procps", "applet": name,
                                 "dispatch_name": dispatch_name, "option": option,
                                 "oracle": oracle, "actual": actual})

    shadow_names = (
        "chage", "chfn", "chgpasswd", "chpasswd", "chsh", "faillog",
        "getsubids", "gpasswd", "groupadd", "groupdel", "groupmod", "grpck",
        "grpconv", "grpunconv", "lastlog", "login", "newgidmap", "newgrp",
        "newuidmap", "newusers", "nologin", "passwd", "pwck", "pwconv",
        "pwunconv", "su", "useradd", "userdel", "usermod", "vipw", "sg",
        "vigr",
    )
    shadow_collisions = {"chfn", "chsh", "login", "newgrp", "nologin", "su", "vigr", "vipw"}
    for name in shadow_names:
        dispatch_name = f"shadow-{name}" if name in shadow_collisions else name
        for option in ("--help", "--version"):
            cases += 1
            oracle = invoke([name, option], executable=shadow_oracle_root / name)
            actual = invoke([str(rustbox), dispatch_name, option])
            if oracle != actual:
                failures.append({"suite": "shadow", "applet": name,
                                 "dispatch_name": dispatch_name, "option": option,
                                 "oracle": oracle, "actual": actual})

    listed_res = invoke([str(rustbox), "--list"])
    listed_applets = [
        line for line in listed_res.get("stdout", b"").decode("utf-8", "replace").splitlines()
        if line
    ]
    if listed_res.get("status") != 0 or len(listed_applets) != 498:
        failures.append({"suite": "multicall", "applet": "--list", "count": len(listed_applets)})

    result = {
        "schema": 1,
        "cases": cases,
        "passed": cases - len(failures),
        "coreutils_applets": len(core_names),
        "util_linux_applets": len(util_names),
        "m4_applets": 1,
        "pkgconf_public_names": len(pkgconf_names),
        "file_applets": 1,
        "patch_applets": 1,
        "sed_applets": 1,
        "diffutils_applets": len(diffutils_names),
        "grep_applets": len(grep_names),
        "gawk_public_names": len(gawk_names) + 1,
        "bc_applets": len(bc_names),
        "attr_applets": len(attr_names),
        "acl_applets": len(acl_names),
        "lz4_public_names": len(lz4_names),
        "less_public_names": len(less_names),
        "gzip_public_names": len(gzip_names),
        "xz_public_names": len(xz_names),
        "zstd_public_names": len(zstd_names),
        "tar_applets": len(tar_names),
        "ncurses_public_names": len(ncurses_names) + 1,
        "findutils_public_names": len(findutils_names),
        "flex_public_names": len(flex_names),
        "bison_public_names": len(bison_names),
        "curl_public_names": len(curl_names),
        "inetutils_programs": len(inetutils_names),
        "kmod_programs": len(kmod_names),
        "procps_programs": len(procps_names),
        "shadow_programs": len(shadow_names),
        "multicall_listed_applets": len(listed_applets),
        "gzip_help_oracle_path_normalized": True,
        "failures": failures,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(
            result,
            indent=2,
            default=lambda value: value.decode("utf-8", "backslashreplace"),
        )
        + "\n",
        encoding="utf-8",
    )
    print(json.dumps({key: result[key] for key in ("cases", "passed", "coreutils_applets", "util_linux_applets", "m4_applets", "pkgconf_public_names", "file_applets", "patch_applets", "sed_applets", "diffutils_applets", "grep_applets", "gawk_public_names", "bc_applets", "attr_applets", "acl_applets", "lz4_public_names", "less_public_names", "gzip_public_names", "xz_public_names", "zstd_public_names", "tar_applets", "ncurses_public_names", "findutils_public_names", "flex_public_names", "bison_public_names", "curl_public_names", "inetutils_programs", "kmod_programs", "procps_programs", "shadow_programs", "multicall_listed_applets")}))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
