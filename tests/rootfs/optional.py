"""Select upstream command groups and share their runtime files in one overlay."""
import argparse
from importlib import import_module
from pathlib import Path
import providers
from admin import provider as admin
from kbd import provider as kbd

recovery = import_module("recovery-provider")
GROUPS = (*admin.PROFILES, "recovery", "console")


def combined(arch, cache, groups=GROUPS, download=False):
    names = [name for name in groups if name in admin.PROFILES]
    entries = admin.overlay(arch, cache, names, download) if names else {}

    def include(files):
        for path, content in files.items():
            if entries.setdefault(path, content) != content:
                raise ValueError(f"conflicting providers for {path}")

    if "recovery" in groups:
        if download:
            providers.fetch(arch, cache, recovery.LOCK)
        include(providers.build(arch, cache, recovery.LOCK, recovery.FILES | recovery.PARTPROBE,
                                recovery.LINKS))
    if "console" in groups:
        if download:
            providers.fetch(arch, cache, kbd.LOCK)
        include(kbd.build(arch, cache))
    providers.validate(entries)
    return entries


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("arch", choices=providers.MACHINES)
    p.add_argument("cache", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("groups", nargs="+", choices=GROUPS)
    p.add_argument("--fetch", action="store_true")
    args = p.parse_args()
    entries = combined(args.arch, args.cache, args.groups, args.fetch)
    providers.pack(entries, args.output)
    size = sum(len(v) for v in entries.values() if isinstance(v, bytes))
    print(args.arch, len(entries), "paths,", size, "file bytes,", args.output.stat().st_size, "gzip bytes")
