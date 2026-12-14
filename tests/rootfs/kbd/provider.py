#!/usr/bin/env python3
"""Build a deterministic Linux virtual-console overlay from Alpine kbd."""
import argparse
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import providers

LOCK = HERE / "SHA256SUMS"
TOOLS = ("chvt deallocvt dumpkeys fgconsole kbdinfo loadkeys openvt psfxtable "
         "setleds setmetamode showconsolefont")
LINKS = ("psfaddtable", "psfgettable", "psfstriptable")
MAPS = ("us", "de")
FONTS = ("default8x16", "lat9w-16")


def assets(names, directory, extension):
    for name in names:
        if not re.fullmatch(r"[a-zA-Z0-9_+-]+", name):
            raise ValueError(f"invalid asset name {name!r}")
        yield f"usr/share/{directory}/{name}.{extension}.gz"


def build(arch, cache, maps=MAPS, fonts=FONTS, shared_musl=False):
    tools = ["bin/kbd_mode", "usr/sbin/setfont", *("usr/bin/" + t for t in TOOLS.split())]
    data = [*assets(maps, "keymaps/xkb", "map"), *assets(fonts, "consolefonts", "psfu")]
    files = {"kbd": {p: p for p in tools}, "kbd-misc": {p: p for p in data}}
    links = {"usr/bin/" + alias: "psfxtable" for alias in LINKS}
    if not shared_musl:
        files.update(providers.MUSL)
        links.update(providers.MUSL_LINK)
    return providers.build(arch, cache, LOCK, files, links)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("arch", choices=providers.MACHINES)
    cli.add_argument("cache", type=Path)
    cli.add_argument("output", type=Path)
    cli.add_argument("--fetch", action="store_true", help="download missing pinned packages")
    cli.add_argument("--shared-musl", action="store_true", help="reuse an existing musl loader")
    cli.add_argument("--keymap", action="append", help="XKB map name, repeatable")
    cli.add_argument("--font", action="append", help="PSFU font name, repeatable")
    args = cli.parse_args()
    if args.fetch:
        providers.fetch(args.arch, args.cache, LOCK)
    entries = build(args.arch, args.cache, args.keymap or MAPS, args.font or FONTS, args.shared_musl)
    providers.pack(entries, args.output)
    print(args.arch, sum(len(v) for v in entries.values() if isinstance(v, bytes)),
          "bytes in regular files,", args.output.stat().st_size, "packed")
