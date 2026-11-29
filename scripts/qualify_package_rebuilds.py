#!/usr/bin/env python3
"""Relink changed package archives together and run every selected package's canonical GCC and Clang suites."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
import fcntl
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from cargo_archive_pilot import snapshot_driver_mount
from check_unused_type_commands import changed_packages
from grouped_inetutils_control import CONTROL_VOLUME
from grouped_small_batches import PACKAGES as SMALL_PACKAGES, batch_name
from qualify_unused_type_batch import PACKAGES, e2fs_engine, plan, routing_engine
from verify_unused_type_rebase import ROOT, digest, read, write_result


def mounted(path):
    return str(Path("/work") / path.resolve().relative_to(ROOT))


def stronger_archives(previous, roots, explicit):
    """Choose cold builds that improve a pinned archive on exactly its original compiler inputs."""
    from recount_identical_ffi import preserves_traversals
    pinned = read(previous)["archives"]
    best = {}
    forced = {read(folder / "pilot.json")["archive"] for folder in explicit}
    for root in roots:
        if not root.is_dir():
            raise ValueError(f"missing cold-build directory {root}")
        for path in sorted(root.glob("*/pilot.json")):
            row = read(path)
            key = row["archive"]
            if key in forced or key not in pinned:
                continue
            parent = pinned[key]["pilot"]
            if (row["control_sha256"] != parent["control_sha256"]
                    or row["parent_sources_sha256"] != parent["parent_sources_sha256"]
                    or row["control_sha256"] == row["candidate_sha256"]
                    or not (Path(key).parts[2] in PACKAGES or e2fs_engine(key, row) or routing_engine(key, row) or batch_name(key))):
                continue
            previous_count = best[key][0] if key in best else parent["raw_pointer_types_removed"]
            if row["raw_pointer_types_removed"] > previous_count and preserves_traversals(parent, row):
                best[key] = row["raw_pointer_types_removed"], path.parent
    return [*explicit, *(best[key][1] for key in sorted(best))]


def qualify(control, previous, link_log, output, replacements, coreutils_volume, *, extra_identical=(), linux_archive_cache=False):
    original = read(previous)
    if original["parent_link_sha256"] != digest(control):
        raise ValueError("package selection belongs to a different compiler control")
    output.mkdir(parents=True, exist_ok=True)
    archives = {key: ROOT / row["directory"] for key, row in original["archives"].items()}
    override = {}
    for path in replacements:
        receipt = read(path / "pilot.json")
        key = receipt["archive"]
        if key in override or receipt["candidate_sha256"] == receipt["control_sha256"]:
            raise ValueError("expected distinct, changed package archives")
        override[key] = path
    same_overrides = set()
    for path in extra_identical:
        row = read(path / "pilot.json")
        key = row["archive"]
        parent = original["archives"].get(key, {}).get("pilot")
        if (key in override or row["candidate_sha256"] != row["control_sha256"]
                or (parent and parent["candidate_sha256"] != row["candidate_sha256"])):
            raise ValueError(f"byte-identical override differs from the pinned candidate for {key}")
        override[key] = path
        same_overrides.add(key)
    from recount_identical_ffi import preserves_traversals
    for key, path in override.items():
        prior = original["archives"].get(key, {}).get("pilot")
        if prior and not preserves_traversals(prior, read(path / "pilot.json")):
            raise ValueError(f"package override drops a bounded implementation for {key}")
    archives.update(override)
    selection = output / "selection.json"
    identical = {key for key, row in original["archives"].items()
                 if key not in override and row["pilot"]["control_sha256"] == row["pilot"]["candidate_sha256"]}
    identical.update(same_overrides)
    selected = plan(control, [path for key, path in archives.items() if key not in identical],
                    extra_foreign=[archives[key] for key in sorted(identical)])
    packages = changed_packages(selected)
    for key, row in original["archives"].items():
        if key not in override and row != selected["archives"][key]:
            raise ValueError(f"unchanged package receipt differs for {key}")
    if selection.exists() and read(selection) != selected:
        raise ValueError("output directory already holds a different compiler selection")
    write_result(selection, selected)
    docker = ["docker", "run", "--rm", "--network", "none", "--platform", "linux/amd64",
              "-v", f"{ROOT}:/work:ro", "-v", f"{output.resolve()}:/results", "-w", "/work"]
    python = ["rustbox-e2fsprogs:2026-11-24", "python3", "-B"]
    from grouped_owned_routes import engines, FIELDS, ARCHIVES, PUBLIC, archive_checks
    owned = engines(selected)
    def run(name, volumes, args):
        image = python[0]
        mounts = [flag for volume, mount in volumes for flag in ("-v", f"{volume}:{mount}:ro")]
        if name == "link" and linux_archive_cache:
            from grouped_link_archive_cache import mounts as cached_archives
            mounts.extend(cached_archives(control, selected))
            if {"iproute2-7.3.0", "e2fsprogs-1.47.4"}.intersection(packages):
                from engine_namespace_cache import IMAGE_ENV, MOUNT, VOLUME
                image = subprocess.check_output(["docker", "image", "inspect", "--format", "{{.Id}}", image],
                                                text=True).strip()
                mounts.extend(["-v", f"{VOLUME}:{MOUNT}", "-e", f"{IMAGE_ENV}={image}"])
        if name == "link":
            # The complete control ELF consumes both slots for every package selection.
            from grouped_engine_control import recovered_mounts
            mounts.extend(recovered_mounts(control, coreutils_volume))
        if name == "commands" and owned:
            mounts.extend(["--tmpfs", "/etc/iproute2", "--tmpfs", "/usr/share/iproute2"])
        # Imports can occur after hours of canonical comparisons. Keep all
        # drivers in this invocation on the same snapshot as its first import.
        with TemporaryDirectory(dir=output) as temp, (output / (name + ".log")).open("w") as log:
            mounts.extend(snapshot_driver_mount(temp))
            if name == "commands":
                tests = Path(temp) / "tests"
                shutil.copytree(ROOT / "tests", tests, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
                mounts.extend(["-v", f"{tests.resolve()}:/work/tests:ro"])
            subprocess.run([*docker, *mounts, image, *python[1:], *args], check=True, stdout=log, stderr=subprocess.STDOUT)
    comparison, elf = (output / "linked" / name for name in ("comparison.json", "rustbox"))
    inetutils = [("rustbox-inetutils-2.8", "/rustbox-inetutils")] if "inetutils-2.8" in packages else []
    gzip = [("rustbox-gzip-1.14", "/rustbox-gzip")] if "gzip-1.14" in packages else []
    m4 = [("rustbox-m4-1.4.21", "/rustbox-m4")] if "m4-1.4.21" in packages else []
    if not comparison.exists():
        run("link", [(coreutils_volume, "/rustbox-coreutils"), ("rustbox-util-linux-2.42.4", "/rustbox-util-linux"), *inetutils, *gzip, *m4],
            ["scripts/qualify_unused_type_batch.py", "link", mounted(control), mounted(link_log),
             "/results/selection.json", "/results/linked"])
    linked = read(comparison)
    if (linked["candidate"]["sha256"] != digest(elf) or linked["selection_sha256"] != digest(selection)
            or linked["parent_link_report_sha256"] != digest(control)
            or linked["parent"]["sha256"] != selected["parent_binary_sha256"]):
        raise ValueError("physical link differs from the selected control or executable")
    for side, field in (("candidate","candidate_sha256"), ("parent","control_sha256")):
        if linked[side]["archive_sha256"] != {k: row["pilot"][field] for k,row in selected["archives"].items()}:
            raise ValueError(f"wrong {side} link inputs")
    commands = output / "commands.json"
    # A receipt is reusable only after checking the executable and selection below.
    if not commands.exists():
        volumes = [("rustbox-" + pkg, "/rustbox-" + name) for pkg,name in (
            ("gawk-5.4.0","gawk"), ("findutils-4.10.0","findutils"), ("kmod-34.3","kmod"), ("shadow-4.20.4","shadow"))]
        for pkg, name in SMALL_PACKAGES.items():
            if pkg in packages:
                volumes.append(("rustbox-" + pkg, "/rustbox-" + name))
        if "procps-ng-4.0.7" in packages:
            volumes.append(("rustbox-procps-ng-4.0.7", "/rustbox-procps"))
        if "file-5.48" in packages:
            volumes.append(("rustbox-file-5.48", "/rustbox-file"))
        if "iproute2-7.3.0" in packages:
            volumes.append(("rustbox-iproute2-7.3.0", "/rustbox-iproute2"))
        if "e2fsprogs-1.47.4" in packages:
            volumes.append(("rustbox-e2fsprogs-1.47.4", "/rustbox-e2fsprogs"))
        run("commands", [*volumes, *inetutils, *gzip], ["scripts/check_unused_type_commands.py", "/results/linked/rustbox",
                                  "/results/selection.json", "/results/linked/comparison.json", "/results/commands.json", "--changed-only"])
    checked = read(commands)
    from check_unused_type_commands import private_filesystem_group, verify_private_filesystem
    if "e2fsprogs-1.47.4" in packages and private_filesystem_group(selected):
        verify_private_filesystem(checked["private_e2fsprogs_filesystem"], digest(elf))
    if owned:
        filters = checked.get("owned_route_tables", {})
        public_reference = read(PUBLIC)
        if (filters.get("engines") != archive_checks(selected) or filters.get("archive_evidence_sha256") != digest(ARCHIVES)
                or filters.get("public_reference_sha256") != digest(PUBLIC)
                or filters.get("comparisons") != {f: public_reference[f] for f in FIELDS}):
            raise ValueError("owned route-table checks differ from the qualified engines or public filters")
        for engine, test, report, field in (
                ("ip", "test_iproute2_prefix_commands.py", "iproute2-prefix-public-control.json", "prefix_filters"),
                ("ss", "test_iproute2_ss_prefix_commands.py", "iproute2-ss-prefix-public-control.json", "ss_prefix_filters")):
            if "prefix_match" in filters["engines"].get(engine, {}):
                reference = read(ROOT / "evidence" / report)
                if (reference["driver_sha256"] != digest(ROOT / "scripts" / test)
                        or filters.get(field) != dict(reference, binary_sha256=checked["binary_sha256"])):
                    raise ValueError(f"public {engine} prefix filters differ from the canonical loopback comparisons")
        if "protodown" in filters["engines"].get("ip", {}):
            from test_iproute2_protodown import PUBLIC_REFERENCE
            if filters.get("protodown_queries") != read(ROOT / "evidence" / PUBLIC_REFERENCE)["profiles"]["empty"]:
                raise ValueError("public protodown queries differ from the canonical IPRoute2 results")
    suites = {package.rsplit("-", 1)[0] + "-" + cc for package in packages for cc in ("gcc","clang")}
    bounded = {Path(key).parts[2] for key, item in selected["archives"].items() if "bounded_parser" in item["pilot"]}
    for key, item in selected["archives"].items():
        if "bounded_cmp" in item["pilot"]:
            cmp = checked.get("bounded_parsers", {}).get(Path(key).parts[2], {}).get("cmp_buffers", {})
            from check_cmp_buffers import verify_baseline
            if cmp.get("baseline_sha256") != verify_baseline(cmp):
                raise ValueError("missing bounded cmp command comparisons for the selected archive")
    if (set(checked.get("bounded_parsers", {})) != bounded or checked["binary_sha256"] != digest(elf) or checked["selection_sha256"] != digest(selection)
            or checked["side"] != "candidate" or set(checked["suites"]) != suites
            or any(s["passed"] <= 0 for s in checked["suites"].values())
            or checked["comparisons"] != sum(s["passed"] for s in checked["suites"].values())):
        raise ValueError("canonical suites differ from the selected packages or executable")
    write_result(output / "verified.json", dict(counts=selected["counts"], selection_sha256=digest(selection),
                 previous_selection_sha256=digest(previous), link=linked, commands=checked))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("control","previous","link_log","output"):
        parser.add_argument(field, type=Path)
    parser.add_argument("--replace", type=Path, action="append", default=[], help="cold archive directory to add or replace")
    parser.add_argument("--identical", type=Path, action="append", default=[], help="include a cold source cleanup with identical archive bytes")
    parser.add_argument("--stronger-from", type=Path, action="append", default=[],
                        help="select higher verified reductions on matching compiler inputs from this directory")
    parser.add_argument("--selected-only", action="store_true", help="qualify the complete supplied compiler selection directly")
    parser.add_argument("--public", action="store_true", help="run dispatch and batch comparisons on the qualified ELF")
    parser.add_argument("--linux-archive-cache", action="store_true",
                        help="mount available checksum-addressed Linux copies of selected host archives")
    parser.add_argument("--coreutils-volume", default=CONTROL_VOLUME)
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.with_name(args.output.name + ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        selected = stronger_archives(args.previous, args.stronger_from, args.replace) if args.stronger_from else args.replace
        if args.selected_only and (selected or args.identical or args.stronger_from):
            parser.error("--selected-only takes the supplied selection without replacements")
        if not args.selected_only and not selected and not args.identical:
            parser.error("supply replacements or --selected-only")
        qualify(args.control, args.previous, args.link_log, args.output, selected, args.coreutils_volume, extra_identical=args.identical,
                linux_archive_cache=args.linux_archive_cache)
        if args.public:
            from qualify_ffi_cohort import public_suites
            public_suites(args.output)
