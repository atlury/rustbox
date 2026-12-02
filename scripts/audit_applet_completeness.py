#!/usr/bin/env python3
# SPDX-License-Identifier: 0BSD
"""Static completeness & zero-stub audit across all 498 rustbox native applets."""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APPLETS_LIB = ROOT / "crates" / "rustbox-applets" / "src" / "lib.rs"
APPLETS_SRC = ROOT / "crates" / "rustbox-applets" / "src"
XCU_PATH = ROOT / "specs" / "posix-2024" / "xcu.json"
BOOTSTRAP_PATH = ROOT / "specs" / "overlays" / "gnu-bootstrap.json"
OUT_PATH = ROOT / "specs" / "applet-completeness.json"

# Verified per-applet / per-module implementation classification grounded in source & upstream sweep
TIER1_MODULES = {"flex_cmd", "file_cmd", "pkgconf", "attr_tools", "acl_tools", "xz_cmd"}

TIER3_MODULES = {
    "curl": "Only file:// is implemented; HTTP/FTP/etc. return exit 1 ('Protocol is disabled') with catalog help/version blobs.",
    "inetutils": "Network daemons/clients are offline catalog/stdin stubs (only hostname/dnsdomainname/logger partial).",
    "ncurses": "Catalog --help/-V and limited terminfo wrappers; upstream lacks automated CLI testsuite.",
    "shadow": "Uses wave*_catalog; password/user account suite validated via C unit tests rather than upstream CLI suite.",
}

# Specific real vs catalog splits inside mixed modules
IPR_REAL = {"ip", "routel"}
E2_REAL = {"compile_et", "mk_cmds", "e2scrub", "e2scrub_all", "mklost+found", "logsave", "chattr", "lsattr", "dumpe2fs", "e2mmpstatus"}
PROCPS_REAL = {"kill", "procps-kill", "pgrep", "pkill", "pidwait", "pidof", "pmap", "ps", "pwdx", "sysctl", "uptime", "procps-uptime", "free", "watch"}


def parse_native_applets() -> list[tuple[str, str]]:
    text = APPLETS_LIB.read_text(encoding="utf-8")
    # Match NativeApplet { name: "...", run: mod::fn }
    entries = re.findall(
        r'NativeApplet\s*\{\s*name:\s*"([^"]+)"\s*,\s*run:\s*([a-zA-Z0-9_]+)::',
        text,
    )
    if not entries:
        # Handle macro native!(name, mod::fn) if used
        entries = re.findall(
            r'native!\(\s*"([^"]+)"\s*,\s*([a-zA-Z0-9_]+)::',
            text,
        )
    return entries


def module_has_catalog_import(mod_name: str) -> bool:
    p = APPLETS_SRC / f"{mod_name}.rs"
    if not p.exists():
        return False
    txt = p.read_text(encoding="utf-8", errors="replace")
    return bool(re.search(r"wave\d+_catalog|procps_catalog|_CATALOG", txt))


def classify(applet: str, mod_name: str, has_catalog: bool) -> tuple[str, str]:
    if mod_name == "iproute2":
        if applet in IPR_REAL:
            return "tier2_partial_engine", "Real netlink implementation for ip/routel subset."
        return "tier3_catalog_stub", "run_ipr_catalog emits compressed help/version and returns 0 no-op on subcommands."
    if mod_name == "e2fsprogs":
        if applet in E2_REAL:
            return "tier2_partial_engine", "Real utility or read-only ext2 inspection."
        return "tier3_catalog_stub", "Catalog help/version shell returning 1 on real disk image operations."
    if mod_name == "procps":
        if applet in PROCPS_REAL:
            return "tier2_partial_engine", "Real /proc reader or process action; formatting/flag gaps in DejaGnu."
        return "tier3_catalog_stub", "Dummy static row (vmstat), uptime alias (w), or silent 0 no-op after --help/-V."
    if mod_name in TIER3_MODULES:
        return "tier3_catalog_stub", TIER3_MODULES[mod_name]
    if mod_name in TIER1_MODULES:
        return "tier1_complete", "Passes >=80%-100% of upstream CLI/fixture suite with full clean-room engine."
    if has_catalog:
        return "tier2_partial_engine", "Real clean-room engine paired with catalog help/version strings."
    return "tier2_partial_engine", "Clean-room #![no_std] #![forbid(unsafe_code)] engine (coreutils/util-linux/GNU text & parser tier)."


def main() -> int:
    entries = parse_native_applets()
    xcu = json.loads(XCU_PATH.read_text(encoding="utf-8"))
    xcu_names = {u["name"] for u in xcu["utilities"]}
    bs = json.loads(BOOTSTRAP_PATH.read_text(encoding="utf-8"))
    bs_required = {
        name
        for group in bs["required_bootstrap_applets"].values()
        for name in group
    }

    records = []
    tier_counts = {"tier1_complete": 0, "tier2_partial_engine": 0, "tier3_catalog_stub": 0}
    bootstrap_stubs = []

    for applet, mod_name in entries:
        has_cat = module_has_catalog_import(mod_name)
        tier, note = classify(applet, mod_name, has_cat)
        tier_counts[tier] += 1
        in_bs = applet in bs_required
        if in_bs and tier == "tier3_catalog_stub":
            bootstrap_stubs.append(applet)
        records.append(
            {
                "applet": applet,
                "module": mod_name,
                "tier": tier,
                "uses_catalog_module": has_cat,
                "in_posix_xcu": applet in xcu_names or (applet == "gawk" and "awk" in xcu_names),
                "in_gnu_bootstrap": in_bs,
                "note": note,
            }
        )

    out = {
        "schema": 1,
        "total_native_applets": len(records),
        "tier_counts": tier_counts,
        "gnu_bootstrap_required_count": len(bs_required),
        "gnu_bootstrap_catalog_stubs": sorted(bootstrap_stubs),
        "applets": records,
    }
    OUT_PATH.write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Wrote {OUT_PATH}: total={len(records)}, tiers={tier_counts}, bootstrap_stubs={bootstrap_stubs}")
    if bootstrap_stubs:
        raise SystemExit(f"ERROR: Found Tier-3 stubs inside gnu-bootstrap set: {bootstrap_stubs}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
