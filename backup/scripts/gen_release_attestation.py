#!/usr/bin/env python3
"""Generate source-bound, fail-closed release attestation, SBOM, evidence digest ledger,
unsafe inventory, and dynamically-computed static-ELF verification report into
evidence/release-attestation.json (Phase 7 / Delta N81)."""
from __future__ import annotations

import argparse
import hashlib
import json
import stat
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ELF_PATH = ROOT / "work/tmp/candidate-elf/rustbox"
RELEASE_SIZE_CEILING = 5_300_000
MANIFEST_PATH = ROOT / "specs/applet-security-manifest.json"
RELEASES_PATH = ROOT / "upstream/releases.json"
COMPLETENESS_PATH = ROOT / "specs/applet-completeness.json"
ISOLATION_PATH = ROOT / "evidence/profile-isolation.json"
OUT_PATH = ROOT / "evidence/release-attestation.json"

EVIDENCE_FILES = {
    "audit_security_regressions": ROOT / "evidence/audit-security-regressions.json",
    "posix_2024_conformance": ROOT / "evidence/posix-2024-conformance.json",
    "cfindings_regressions": ROOT / "evidence/cfindings-regressions.json",
    "vm_privileged_linux_6_12": ROOT / "evidence/vm-privileged-tests.json",
    "external_rbox_suites": ROOT / "evidence/external-rbox-suites.json",
    "profile_isolation": ISOLATION_PATH,
    "applet_completeness": COMPLETENESS_PATH,
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def run_capture(cmd: list[str]) -> str:
    return subprocess.check_output(cmd, cwd=ROOT, text=True).strip()


def load_json_if_exists(path: Path) -> dict | None:
    if path.is_file():
        return json.loads(path.read_text(encoding="utf-8"))
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate fail-closed Rustbox release attestation.")
    parser.add_argument(
        "--require-clean",
        action="store_true",
        help="Fail unless tracked git tree is clean, manifest matches HEAD, and --repro-hashes verify.",
    )
    parser.add_argument(
        "--repro-hashes",
        nargs=2,
        metavar=("PASS1_SHA256", "PASS2_SHA256"),
        help="Two independent reproducible-build SHA-256 digests to compare against the artifact.",
    )
    args = parser.parse_args()

    errors: list[str] = []

    if not ELF_PATH.is_file():
        print(f"ERROR: Missing ELF artifact: {ELF_PATH}", file=sys.stderr)
        return 1

    elf_st = ELF_PATH.stat()
    if elf_st.st_size >= RELEASE_SIZE_CEILING:
        print(f"ERROR: ELF is {elf_st.st_size} bytes; release requires fewer than {RELEASE_SIZE_CEILING}.", file=sys.stderr)
        return 1

    git_rev = run_capture(["git", "rev-parse", "HEAD"])
    git_branch = run_capture(["git", "rev-parse", "--abbrev-ref", "HEAD"])
    # Check cleanliness of all tracked build/source/spec/script inputs (evidence/*.json are gate outputs).
    source_dirty_out = run_capture(
        [
            "git",
            "status",
            "--porcelain",
            "--untracked-files=no",
            "--",
            "Cargo.toml",
            "Cargo.lock",
            "src",
            "crates",
            "specs",
            "scripts",
            "upstream",
            "docs",
        ]
    )
    git_tracked_dirty = bool(source_dirty_out)
    if args.require_clean and git_tracked_dirty:
        errors.append(f"tracked source/spec/script tree is dirty (--require-clean refused): {source_dirty_out}")

    # Prove manifest in working tree matches the named git_commit byte-for-byte (no mixed-source attestation)
    manifest_disk_sha = sha256_file(MANIFEST_PATH)
    manifest_head_bytes = subprocess.check_output(
        ["git", "show", f"{git_rev}:specs/applet-security-manifest.json"],
        cwd=ROOT,
    )
    manifest_head_sha = sha256_bytes(manifest_head_bytes)
    manifest_matches_head = manifest_disk_sha == manifest_head_sha
    if not manifest_matches_head:
        errors.append(
            f"mixed-source manifest mismatch: disk={manifest_disk_sha[:16]} != HEAD({git_rev[:8]})={manifest_head_sha[:16]}"
        )

    safe_audit = json.loads(run_capture(["python3", "scripts/audit_safe_rust.py"]))
    safe_crates = safe_audit.get("safe_crates", {})
    if safe_crates.get("raw_pointers", 1) != 0 or safe_crates.get("unsafe_tokens", 1) != 0:
        errors.append(f"safe_rust_audit violation: {safe_crates}")

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    releases = json.loads(RELEASES_PATH.read_text(encoding="utf-8"))
    elf_sha256 = sha256_file(ELF_PATH)

    # Dynamically inspect static freestanding ELF properties & container SHA-256 via Docker readelf
    inspect_out = subprocess.check_output(
        [
            "docker",
            "run",
            "--rm",
            "--platform",
            "linux/amd64",
            "-v",
            "rustbox-work-sync:/work:ro",
            "rustbox-e2fsprogs:2026-11-24",
            "sh",
            "-c",
            (
                "sha256sum /work/work/tmp/candidate-elf/rustbox | awk '{print $1}'; "
                "echo '---DYN---'; readelf -d /work/work/tmp/candidate-elf/rustbox 2>&1; "
                "echo '---HDR---'; readelf -h /work/work/tmp/candidate-elf/rustbox 2>&1; "
                "echo '---PHDR---'; readelf -lW /work/work/tmp/candidate-elf/rustbox 2>&1"
            ),
        ],
        text=True,
    )
    sec_sha, rest = inspect_out.split("---DYN---", 1)
    sec_dyn, rest = rest.split("---HDR---", 1)
    sec_hdr, sec_phdr = rest.split("---PHDR---", 1)

    container_elf_sha256 = sec_sha.strip()
    container_sha_matches = container_elf_sha256 == elf_sha256
    if not container_sha_matches:
        errors.append(
            f"container ELF SHA-256 ({container_elf_sha256[:16]}) != host ELF SHA-256 ({elf_sha256[:16]})"
        )

    dt_needed = [
        line.strip()
        for line in sec_dyn.splitlines()
        if "NEEDED" in line and "Shared library" in line
    ]
    no_dynamic_section = "There is no dynamic section" in sec_dyn and len(dt_needed) == 0
    is_elf64_x86_64 = ("ELF64" in sec_hdr) and ("X86-64" in sec_hdr)
    no_interp_or_dynamic_phdr = not any(
        line.strip().startswith(("INTERP", "DYNAMIC")) for line in sec_phdr.splitlines()
    )
    static_freestanding_elf = (
        container_sha_matches
        and no_dynamic_section
        and is_elf64_x86_64
        and no_interp_or_dynamic_phdr
    )

    elf_mode_octal = oct(stat.S_IMODE(elf_st.st_mode))
    has_suid_or_sgid = (elf_st.st_mode & 0o6000) != 0

    if not static_freestanding_elf:
        errors.append(
            f"ELF is not a verified static freestanding x86_64 ELF: "
            f"no_dyn={no_dynamic_section} elf64_x86_64={is_elf64_x86_64} no_interp_phdr={no_interp_or_dynamic_phdr}"
        )
    if dt_needed:
        errors.append(f"ELF has DT_NEEDED entries: {dt_needed}")
    if has_suid_or_sgid:
        errors.append(f"ELF has setuid/setgid bits set: {elf_mode_octal}")

    # Dynamically compute two-pass reproducibility from supplied pass hashes (never hardcoded)
    if args.repro_hashes:
        h1, h2 = [h.strip().lower() for h in args.repro_hashes]
        repro_verified = (len(h1) == 64) and (h1 == h2) and (h1 == elf_sha256)
        repro_detail = {"pass1_sha256": h1, "pass2_sha256": h2, "verified": repro_verified}
    else:
        repro_verified = False
        repro_detail = {"pass1_sha256": None, "pass2_sha256": None, "verified": False}
    if args.require_clean and not repro_verified:
        errors.append(f"two-pass reproducible SHA-256 verification failed or omitted: {repro_detail}")

    # Verify manifest release gate (Rule 8: all release applets must be maturity=releasable)
    manifest_gate = subprocess.run(
        ["python3", "scripts/gen_security_manifest.py", "--validate", "--check-release"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if manifest_gate.returncode != 0:
        errors.append(f"manifest release gate failed: {manifest_gate.stderr.strip() or manifest_gate.stdout.strip()}")

    # Hash every evidence input and verify freshness + exact ELF/commit provenance
    evidence_digests: dict[str, dict[str, str | bool | None]] = {}
    loaded: dict[str, dict | None] = {}
    for key, path in EVIDENCE_FILES.items():
        data = load_json_if_exists(path)
        loaded[key] = data
        if data is None:
            errors.append(f"missing required evidence file: {path.relative_to(ROOT)}")
            evidence_digests[key] = {"path": str(path.relative_to(ROOT)), "sha256": None, "bound_to_artifact": False}
            continue
        bound_ok = True
        recorded_ref: str | None = None
        if key == "posix_2024_conformance":
            recorded_ref = (data.get("elf") or {}).get("sha256")
            bound_ok = recorded_ref == elf_sha256
        elif key in (
            "audit_security_regressions",
            "cfindings_regressions",
            "vm_privileged_linux_6_12",
            "external_rbox_suites",
        ):
            recorded_ref = data.get("elf_sha256")
            bound_ok = recorded_ref == elf_sha256
        elif key == "profile_isolation":
            recorded_ref = data.get("git_commit")
            bound_ok = recorded_ref == git_rev
        elif key == "applet_completeness":
            recorded_ref = str(data.get("total_native_applets"))
            bound_ok = data.get("total_native_applets") == len(manifest.get("applets", []))
        if not bound_ok:
            errors.append(
                f"stale/unbound evidence {path.relative_to(ROOT)}: recorded={recorded_ref} expected={elf_sha256 if key != 'profile_isolation' else git_rev}"
            )
        evidence_digests[key] = {
            "path": str(path.relative_to(ROOT)),
            "sha256": sha256_file(path),
            "recorded_binding": recorded_ref,
            "bound_to_artifact": bound_ok,
        }

    audit_reg = loaded["audit_security_regressions"]
    posix_reg = loaded["posix_2024_conformance"]
    cfind_reg = loaded["cfindings_regressions"]
    vm_reg = loaded["vm_privileged_linux_6_12"]
    ext_reg = loaded["external_rbox_suites"]
    isolation = loaded["profile_isolation"]
    completeness = loaded["applet_completeness"]

    # Enforce mandatory release gates (fail closed on ANY non-zero failure count!)
    if not audit_reg or audit_reg.get("total", 0) <= 0 or audit_reg.get("failed", 1) != 0:
        errors.append(f"audit_security_regressions gate failed: {audit_reg and {'passed': audit_reg.get('passed'), 'failed': audit_reg.get('failed')}}")
    if not posix_reg or (posix_reg.get("summary") or {}).get("total", 0) <= 0 or (posix_reg.get("summary") or {}).get("failed", 1) != 0:
        errors.append(f"posix_2024_conformance gate failed: {posix_reg and posix_reg.get('summary')}")
    if not cfind_reg or cfind_reg.get("total", 0) <= 0 or cfind_reg.get("failed", 1) != 0:
        errors.append(f"cfindings_regressions gate failed: {cfind_reg and {'passed': cfind_reg.get('passed'), 'failed': cfind_reg.get('failed')}}")
    if not vm_reg or not vm_reg.get("vm_done_marker") or vm_reg.get("total", 0) <= 0 or vm_reg.get("failed", 1) != 0:
        errors.append(f"vm_privileged_linux_6_12 gate failed: {vm_reg and {'passed': vm_reg.get('passed'), 'failed': vm_reg.get('failed')}}")
    if not ext_reg or not ext_reg.get("rboxc") or ext_reg["rboxc"].get("total", 0) <= 0 or ext_reg["rboxc"].get("failed", 1) != 0:
        errors.append(f"external_rboxc_contracts gate failed: {ext_reg and ext_reg.get('rboxc')}")
    if not isolation or not isolation.get("all_pass"):
        errors.append(f"profile_isolation gate failed: {isolation and isolation.get('all_pass')}")
    if not completeness or completeness.get("tier_counts", {}).get("tier3_catalog_stub", 1) != 0 or completeness.get("gnu_bootstrap_catalog_stubs"):
        errors.append(f"applet_completeness gate failed: {completeness and completeness.get('tier_counts')}")

    if errors:
        print("ERROR: Release attestation generation FAILED mandatory provenance/gate checks:", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    # Workspace Cargo crate SBOM (zero external runtime crates; pure workspace crates)
    sbom_components = [
        {"type": "application", "name": "rustbox", "version": "0.1.0", "license": "GPL-3.0-or-later", "path": "Cargo.toml"},
        {"type": "library", "name": "rustbox-core", "version": "0.1.0", "license": "GPL-3.0-or-later", "path": "crates/rustbox-core/Cargo.toml"},
        {"type": "library", "name": "rustbox-applets", "version": "0.1.0", "license": "GPL-3.0-or-later", "path": "crates/rustbox-applets/Cargo.toml"},
        {"type": "library", "name": "rustbox-sys", "version": "0.1.0", "license": "GPL-3.0-or-later", "path": "crates/rustbox-sys/Cargo.toml"},
        {"type": "library", "name": "rustbox-multicall-abi", "version": "0.1.0", "license": "GPL-3.0-or-later", "path": "crates/rustbox-multicall-abi/Cargo.toml"},
    ]
    for pkg, info in sorted(releases.get("releases", {}).items()):
        sbom_components.append(
            {
                "type": "oracle-source",
                "name": pkg,
                "version": info.get("version", "pinned"),
                "sha256": info.get("sha256", ""),
            }
        )

    assert audit_reg and posix_reg and cfind_reg and vm_reg and ext_reg and isolation and completeness

    attestation = {
        "schema_version": 2,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_revision": {
            "git_commit": git_rev,
            "git_branch": git_branch,
            "git_tracked_tree_clean": not git_tracked_dirty,
            "manifest_matches_git_commit": manifest_matches_head,
        },
        "artifact": {
            "path": str(ELF_PATH.relative_to(ROOT)),
            "profile": "rustbox-target",
            "size_bytes": elf_st.st_size,
            "sha256": elf_sha256,
            "mode_octal": elf_mode_octal,
            "has_setuid_or_setgid": has_suid_or_sgid,
            "dt_needed": dt_needed,
            "no_dynamic_section": no_dynamic_section,
            "no_interp_or_dynamic_phdr": no_interp_or_dynamic_phdr,
            "elf64_x86_64": is_elf64_x86_64,
            "static_freestanding_elf": static_freestanding_elf,
            "reproducible_two_pass_sha256_verified": repro_verified,
            "reproducible_passes": repro_detail,
        },
        "security_manifest": {
            "path": str(MANIFEST_PATH.relative_to(ROOT)),
            "policy_version": manifest.get("policy_version"),
            "sha256": manifest_disk_sha,
            "git_commit_sha256": manifest_head_sha,
            "applet_count": len(manifest.get("applets", [])),
            "releasable_count": sum(
                1 for a in manifest.get("applets", []) if a.get("maturity") == "releasable"
            ),
            "release_gate_check": "PASS",
        },
        "upstream_oracles": {
            "path": str(RELEASES_PATH.relative_to(ROOT)),
            "sha256": sha256_file(RELEASES_PATH),
            "package_count": len(releases.get("releases", {})),
        },
        "safe_rust_and_unsafe_inventory": safe_audit,
        "applet_completeness": {
            "schema": completeness.get("schema"),
            "total_native_applets": completeness.get("total_native_applets"),
            "tier_counts": completeness.get("tier_counts"),
            "gnu_bootstrap_required_count": completeness.get("gnu_bootstrap_required_count"),
            "gnu_bootstrap_catalog_stubs": completeness.get("gnu_bootstrap_catalog_stubs", []),
        },
        "profile_isolation": isolation.get("profiles"),
        "evidence_digests": evidence_digests,
        "mandatory_release_gates": {
            "audit_security_regressions": {
                "passed": audit_reg["passed"],
                "total": audit_reg["total"],
                "failed": audit_reg["failed"],
            },
            "posix_2024_conformance": {
                "passed": posix_reg["summary"]["passed"],
                "total": posix_reg["summary"]["total"],
                "failed": posix_reg["summary"]["failed"],
            },
            "cfindings_regressions": {
                "passed": cfind_reg["passed"],
                "total": cfind_reg["total"],
                "failed": cfind_reg["failed"],
            },
            "vm_privileged_linux_6_12": {
                "passed": vm_reg["passed"],
                "total": vm_reg["total"],
                "failed": vm_reg["failed"],
                "kernel_version": vm_reg.get("kernel_version"),
            },
            "external_rboxc_contracts": {
                "passed": ext_reg["rboxc"]["passed"],
                "total": ext_reg["rboxc"]["total"],
                "failed": ext_reg["rboxc"]["failed"],
            },
        },
        "advisory_upstream_parity_suites": {
            "note": "Reported in full without omission; includes pruned non-target utilities (ps/getconf/mesg/who/logname) and remaining upstream GNU/POSIX parity deltas.",
            "external_rbox": {
                "passed": ext_reg["rbox"]["passed"],
                "failed": ext_reg["rbox"]["failed"],
                "ignored": ext_reg["rbox"].get("ignored", 0),
                "returncode": ext_reg["rbox"].get("returncode"),
            },
            "external_rboxv": {
                "passed": ext_reg["rboxv"]["passed"],
                "total": ext_reg["rboxv"]["total"],
                "failed": ext_reg["rboxv"]["failed"],
            },
            "external_rbox_gnu_complex": {
                "passed": ext_reg["rbox_gnu_complex"]["passed"],
                "total": ext_reg["rbox_gnu_complex"]["total"],
                "failed": ext_reg["rbox_gnu_complex"]["failed"],
            },
        },
        "sbom": {
            "format": "rustbox-cyclonedx-lite-v1",
            "component_count": len(sbom_components),
            "components": sbom_components,
        },
    }

    payload_bytes = json.dumps(attestation, sort_keys=True, separators=(",", ":")).encode("utf-8")
    attestation["attestation_sha256"] = sha256_bytes(payload_bytes)

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(attestation, indent=2) + "\n", encoding="utf-8")
    print(
        f"Wrote {OUT_PATH}: commit={git_rev[:12]} clean={not git_tracked_dirty} "
        f"elf_size={elf_st.st_size} sha256={elf_sha256[:16]}... "
        f"static_freestanding={static_freestanding_elf} repro={repro_verified} "
        f"applets={attestation['security_manifest']['applet_count']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
