#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Positive and negative validation tests for specs/applet-security-manifest.json (Phase 0)."""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gen_security_manifest as gm


def main() -> int:
    manifest = json.loads(gm.MANIFEST_PATH.read_text(encoding="utf-8"))

    # Positive: real repo manifest passes all structural + bijection checks
    errs = gm.validate_manifest(manifest, check_repo_bijection=True, check_release=False)
    assert not errs, f"Real manifest failed validation: {errs}"
    assert len(manifest["applets"]) == 190, f"Expected 190 applets, got {len(manifest['applets'])}"

    # Negative Rule 1: duplicate names rejected
    m1 = copy.deepcopy(manifest)
    m1["applets"].append(copy.deepcopy(m1["applets"][0]))
    e1 = gm.validate_manifest(m1, check_repo_bijection=False)
    assert any("Rule 1" in e for e in e1), f"Rule 1 not caught: {e1}"

    # Negative Rule 2: unsorted or ambiguous aliases rejected
    m2 = copy.deepcopy(manifest)
    m2["applets"][0], m2["applets"][1] = m2["applets"][1], m2["applets"][0]
    e2 = gm.validate_manifest(m2, check_repo_bijection=False)
    assert any("Rule 2" in e for e in e2), f"Rule 2 (unsorted) not caught: {e2}"

    m2b = copy.deepcopy(manifest)
    m2b["applets"][0]["canonical"] = "nonexistent-applet"
    e2b = gm.validate_manifest(m2b, check_repo_bijection=False)
    assert any("Rule 2" in e for e in e2b), f"Rule 2 (bad alias) not caught: {e2b}"

    # Negative Rule 3: selected applet whose family is disabled in profile rejected
    m3 = copy.deepcopy(manifest)
    m3["profiles"]["kernel-builder"]["families"] = [
        f for f in m3["profiles"]["kernel-builder"]["families"] if f != "fam-file-magic"
    ]
    e3 = gm.validate_manifest(m3, check_repo_bijection=False)
    assert any("Rule 3" in e for e in e3), f"Rule 3 not caught: {e3}"

    # Negative Rule 4: orphan module on disk not declared in manifest/shared_helpers rejected
    m4 = copy.deepcopy(manifest)
    m4["shared_helper_modules"].pop("copy_common", None)
    e4 = gm.validate_manifest(m4, check_repo_bijection=True)
    assert any("Rule 4" in e for e in e4), f"Rule 4 not caught: {e4}"

    # Negative Rule 5: privileged applet missing explicit sandbox or using in-process execution rejected
    m5 = copy.deepcopy(manifest)
    for a in m5["applets"]:
        if a["name"] == "mount":
            a["execution"] = "in-process-safe"
            a["landlock_rationale"] = ""
    e5 = gm.validate_manifest(m5, check_repo_bijection=False)
    assert any("Rule 5" in e for e in e5), f"Rule 5 not caught: {e5}"

    # Negative Rule 6: privilege request broader than recorded effects rejected
    m6 = copy.deepcopy(manifest)
    for a in m6["applets"]:
        if a["name"] == "cat":
            a["privilege"] = "root-required"
            a["execution"] = "exec-self"
    e6 = gm.validate_manifest(m6, check_repo_bijection=False)
    assert any("Rule 6" in e for e in e6), f"Rule 6 not caught: {e6}"

    # Negative Rule 7: sandboxed applet missing enforcement tests rejected
    m7 = copy.deepcopy(manifest)
    m7["applets"][10]["tests"] = []
    e7 = gm.validate_manifest(m7, check_repo_bijection=False)
    assert any("Rule 7" in e for e in e7), f"Rule 7 not caught: {e7}"

    # Negative Rule 8: quarantined/experimental applet in release profile rejected under --check-release
    m8 = copy.deepcopy(manifest)
    m8["applets"][0]["maturity"] = "quarantined"
    e8 = gm.validate_manifest(m8, check_repo_bijection=False, check_release=True)
    assert any("Rule 8" in e for e in e8), f"Rule 8 not caught: {e8}"

    # Phase 2 Gate 1: No setuid/setgid installation or setcap in repo packaging/scripts
    # (exclude security test suites that deliberately test setuid rejection).
    import re
    repo_root = Path(__file__).resolve().parent.parent
    setuid_pat = re.compile(r"\b(setcap|chmod\s+[^\n]*(u\+s|g\+s|\b[246][0-7]{3}\b))")
    allowed_test_files = {
        "test_security_manifest.py",
        "run_audit_security_regressions.py",
        "run_cfindings_regressions.py",
        "run_posix_conformance.py",
        "run_vm_privileged_tests.py",
    }
    for script in sorted((repo_root / "scripts").glob("*")):
        if not script.is_file() or script.name in allowed_test_files:
            continue
        text = script.read_text(encoding="utf-8", errors="ignore")
        assert not setuid_pat.search(text), f"Prohibited setuid/setcap pattern in {script}"

    # Phase 2 Gate 2: Every public dispatch entry point routes through security_gate
    applets_lib = (repo_root / "crates/rustbox-applets/src/lib.rs").read_text(encoding="utf-8")
    top_lib = (repo_root / "src/lib.rs").read_text(encoding="utf-8")
    assert "security_gate::enforce_and_dispatch" in applets_lib
    assert "(a.run)(" not in applets_lib, "Direct applet invocation bypass found in rustbox-applets/src/lib.rs"
    assert "dispatch_with_context" in top_lib
    assert "enforce_non_applet_invocation" in top_lib

    # Phase 3 Gate: posix_shell and posix_make are removed; manifest forbids them
    assert not (repo_root / "crates/rustbox-applets/src/posix_shell.rs").exists()
    assert not (repo_root / "crates/rustbox-applets/src/posix_make.rs").exists()
    applet_names = {a["name"] for a in manifest["applets"]}
    assert "sh" not in applet_names and "make" not in applet_names

    # Phase 4 Gate: Central dispatch gate applies generated Seccomp-BPF and Landlock profiles
    gate_src = (repo_root / "crates/rustbox-applets/src/security_gate.rs").read_text(encoding="utf-8")
    sandbox_src = (repo_root / "crates/rustbox-core/src/sandbox.rs").read_text(encoding="utf-8")
    assert "apply_sandbox_profile" in gate_src
    assert "build_seccomp_bpf" in gate_src
    assert "LANDLOCK_FS_WRITE_MUTATE_MASK" in gate_src
    assert "AUDIT_ARCH_X86_64" in sandbox_src
    assert "X32_SYSCALL_BIT" in sandbox_src

    # Phase 5 Gate: Audited safe_fs primitives exist and high-risk storage/mount applets call them
    safe_fs_src = (repo_root / "crates/rustbox-applets/src/safe_fs.rs").read_text(encoding="utf-8")
    for sym in (
        "open_beneath_nofollow",
        "open_block_or_image_verified",
        "create_temp_excl_in_dir",
        "atomic_replace_in_dir",
        "safe_dir_walk",
    ):
        assert f"pub fn {sym}" in safe_fs_src, f"Missing safe_fs primitive: {sym}"
    for applet_file in ("mkswap.rs", "fdisk.rs", "sfdisk.rs", "wipefs.rs", "mount.rs"):
        src = (repo_root / "crates/rustbox-applets/src" / applet_file).read_text(encoding="utf-8")
        assert "crate::safe_fs::" in src, f"{applet_file} not migrated to crate::safe_fs"

    # Phase 6 / Delta N78 Gate: Central parser resource limits are wired into production
    # parsers/extractors/decompressors/traversers and exercised by over-limit integration tests.
    limits_src = (repo_root / "crates/rustbox-core/src/limits.rs").read_text(encoding="utf-8")
    fuzz_src = (repo_root / "crates/rustbox-applets/tests/fuzz_parsers.rs").read_text(encoding="utf-8")
    assert "pub struct ResourceBudget" in limits_src
    assert "pub fn checked_alloc_bytes" in limits_src
    assert "pub fn redact_secret_for_diag" in limits_src
    for fn_name in (
        "fuzz_compression_roundtrips_and_malformed_streams",
        "fuzz_tar_roundtrips_and_adversarial_headers",
        "fuzz_partition_tables_and_superblocks_fdisk_sfdisk_blkid",
        "fuzz_regex_and_script_parsers_grep_sed_gawk",
        "fuzz_cpio_readelf_hexdump_malformed_inputs",
        "fuzz_file_magic_and_ar_patch_diff_parsers",
        "fuzz_shell_bison_flex_m4_bc_parsers",
        "fuzz_mountinfo_fstab_passwd_getopt_and_dns_network_parsers",
        "resource_budget_over_limit_enforcement_n78",
    ):
        assert f"fn {fn_name}" in fuzz_src, f"Missing fuzz/over-limit target: {fn_name}"
    for rel_path, expected_sym in (
        ("crates/rustbox-applets/src/tar.rs", "resource_budget_for_env"),
        ("crates/rustbox-applets/src/cpio.rs", "resource_budget_for_env"),
        ("crates/rustbox-applets/src/gzip_cmd.rs", "resource_budget_for_env"),
        ("crates/rustbox-applets/src/bzip2_cmd.rs", "resource_budget_for_env"),
        ("crates/rustbox-applets/src/xz_cmd.rs", "resource_budget_for_env"),
        ("crates/rustbox-applets/src/zstd_cmd.rs", "resource_budget_for_env"),
        ("crates/rustbox-applets/src/lz4_cmd.rs", "resource_budget_for_env"),
        ("crates/rustbox-applets/src/fdisk.rs", "checked_alloc_bytes"),
        ("crates/rustbox-applets/src/sfdisk.rs", "checked_alloc_bytes"),
        ("crates/rustbox-applets/src/file_cmd.rs", "resource_budget_for_env"),
        ("crates/rustbox-applets/src/bison_cmd.rs", "resource_budget_for_env"),
        ("crates/rustbox-applets/src/pkgconf.rs", "resource_budget_for_env"),
        ("crates/rustbox-applets/src/bc_dc.rs", "resource_budget_for_env"),
        ("crates/rustbox-applets/src/gawk.rs", "resource_budget_for_env"),
        ("crates/rustbox-applets/src/patch.rs", "resource_budget_for_env"),
        ("crates/rustbox-applets/src/column.rs", "resource_budget_for_env"),
        ("crates/rustbox-applets/src/split.rs", "resource_budget_for_env"),
        ("crates/rustbox-applets/src/net_fetch.rs", "resource_budget_for_env"),
        ("crates/rustbox-applets/src/safe_fs.rs", "ResourceBudget"),
        ("crates/rustbox-core/src/bzip2.rs", "ResourceBudget"),
        ("crates/rustbox-core/src/http_client.rs", "ResourceBudget"),
        ("crates/rustbox-core/src/blkid_probe.rs", "MAX_PART_ENTRIES"),
    ):
        prod = (repo_root / rel_path).read_text(encoding="utf-8").split("#[cfg(test)]")[0]
        assert expected_sym in prod, f"N78 wiring missing in {rel_path}: {expected_sym}"

    # Delta N80 Gate: Bidirectional check between child-spawn callsites and manifest child_policy:
    # 1) Every standalone module that spawns children must declare child_policy != "no-child"
    #    and a child-capable syscall_profile (prevents install -s regression).
    # 2) Every module without child-spawn callsites must declare child_policy == "no-child"
    #    (prevents over-privileged execve-capable sandboxes on in-process generators like bison/flex).
    spawn_pat = re.compile(
        r"\b(execvp|execvp_with_env|execvp_env_full|execvp_raw_env|execv_direct|"
        r"fork_exec_capture|fork_exec_stdio|fork_exec_wait_flock|fork_exec_wait_ns|"
        r"spawn_exec|setsid_exec|run_with_timeout|spawn_filter_pipe|spawn_sort_compressor)\s*\("
    )
    multi_applet_non_spawners: set[str] = set()
    mod_map = {}
    for a in manifest["applets"]:
        mod_map.setdefault(a["module"], []).append(a)
    for mod, entries in sorted(mod_map.items()):
        p = repo_root / "crates/rustbox-applets/src" / f"{mod}.rs"
        if not p.is_file():
            continue
        prod = p.read_text(encoding="utf-8").split("#[cfg(test)]")[0]
        if spawn_pat.search(prod):
            for a in entries:
                if a["name"] in multi_applet_non_spawners:
                    continue
                assert a["child_policy"] != "no-child", (
                    f"N80 mismatch: {a['name']} ({mod}.rs) spawns children but has child_policy=no-child"
                )
                assert a["syscall_profile"] in {"build-tool", "archive-tool", "mount-admin", "process-inspector"}, (
                    f"N80 mismatch: {a['name']} ({mod}.rs) spawns children but has syscall_profile={a['syscall_profile']}"
                )
        else:
            for a in entries:
                assert a["child_policy"] == "no-child", (
                    f"N80 over-privilege: {a['name']} ({mod}.rs) has zero child spawns but declares child_policy={a['child_policy']}"
                )

    print("PASS: all 16 manifest, packaging, dispatch-gate, fresh-process, sandbox, safe_fs, limits/fuzz, and N80 spawn-consistency tests succeeded.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
