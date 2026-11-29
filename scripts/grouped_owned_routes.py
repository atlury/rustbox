"""Bind the owned IPRoute2 tables in a grouped ELF to the engine archive and public filter checks."""
# SPDX-License-Identifier: GPL-2.0-or-later
from pathlib import Path

from archive_selection_delta import checksum, encoded
from check_cargo_private_inlines import ROOT, digest
from verify_unused_type_rebase import read

ARCHIVES = ROOT / "evidence/iproute2-joint-owned-group-table-all.json"
PUBLIC = ROOT / "evidence/iproute2-joint-owned-group-table-ip-multicall.json"
FIELDS = ("route_table_filters", "group_public_comparisons", "dsfield_public_comparisons")


def engines(selection):
    return {Path(key).name[3:-8]: item for key, item in selection["archives"].items()
            if Path(key).parts[2] == "iproute2-7.3.0" and "group_helper_sha256" in item["pilot"]}


def archive_checks(selection):
    qualified = read(ARCHIVES)["engines"]
    results = {}
    for name, item in engines(selection).items():
        row = item["pilot"]
        proof = qualified[name]
        directory = ROOT / item["directory"]
        if read(directory / "pilot.json") != row or digest(directory / Path(row["archive"]).name) != row["candidate_sha256"]:
            raise ValueError(f"owned {name} tables differ from the selected archive")
        if proof["archive"] == row:
            reports = proof["comparisons"]
        else:
            current = read(directory.parent / (name + ".json"))
            if current["archive"] != row or current["link_sha256"] != selection["parent_link_sha256"]:
                raise ValueError(f"owned {name} tables need canonical checks on the current sources")
            reports = current["checks"]
            for kind, reference in (("group", "iproute2-group-names-pilot.json"), ("route", "iproute2-route-tables-standalone.json")):
                raw = directory.parent / f"{name}-{kind}.json"
                observed = read(raw)
                original = read(ROOT / "evidence" / reference)
                expected = dict(row, helper_sha256=row["group_helper_sha256" if kind == "group" else "helper_sha256"])
                def profiles(report):
                    return [dict(p, public_statuses=[]) for p in report["profiles"]]
                if (reports[kind]["canonical_reference"] != reference or digest(raw) != reports[kind]["report_sha256"]
                        or any(observed[k] != value for k, value in expected.items())
                        or any(observed[k] != original[k] for k in ("driver_sha256", "oracle_compilers", "memcheck_runs", "canonical_sha256", "helper_sha256"))
                        or profiles(observed) != profiles(original)):
                    raise ValueError(f"canonical {kind} report differs for {name}")

        expected = {"group", "route"}
        if "protodown_helper_sha256" in row:
            from test_iproute2_protodown import REFERENCE, verify_archive
            raw = directory.parent / f"{name}-protodown.json"
            verify_archive(read(raw), row)
            if reports.get("protodown") != dict(report_sha256=digest(raw), canonical_reference=REFERENCE):
                raise ValueError(f"missing canonical protodown checks for {name}")
            expected.add("protodown")
        if "route_prefix_match" in row:
            from iproute2_prefix_match import checked_oracle
            if reports.get("prefix_match") != checked_oracle(row["route_prefix_match"]):
                raise ValueError(f"prefix comparison differs for {name}")
            expected.add("prefix_match")
        if "route_cmsg" in row:
            from bounded_cmsg_next import checked_oracle
            if reports.get("cmsg") != checked_oracle(row["route_cmsg"]):
                raise ValueError(f"ancillary-message comparison differs for {name}")
            expected.add("cmsg")
        if "route_attr_readers" in row:
            from iproute2_attr_readers import checked_oracle
            if reports.get("attr_readers") != checked_oracle(row["route_attr_readers"]):
                raise ValueError(f"attribute reader comparison differs for {name}")
            expected.add("attr_readers")
        if "route_socket_layouts" in row:
            from qualify_socket_message_archives import checked_layout
            if reports.get("socket_layouts") != checked_layout(row["route_socket_layouts"]):
                raise ValueError(f"socket layout ABI checks differ for {name}")
            expected.add("socket_layouts")
        if "route_foreign_declarations" in row:
            from build_iproute2_group_route_tables import checked_foreign
            if reports.get("foreign_declarations") != checked_foreign(row["route_foreign_declarations"]):
                raise ValueError("routing archive private declaration diagnostics differ")
            expected.add("foreign_declarations")
        fingerprints = {}
        if "route_private_exports" in row:
            from iproute2_private_exports import checked_stage
            stage = row["route_private_exports"]
            if reports.get("private_exports") != checked_stage(name, stage):
                raise ValueError("routing archive private namespace receipt differs")
            expected.add("private_exports")
            # This check is stored in the compiler receipt. Bind the exact
            # functions, source hashes and inventory used for this engine.
            fingerprints["private_exports"] = checksum(encoded(stage))
        if set(reports) != expected:
            raise ValueError(f"incomplete owned {name} archive comparisons")
        fingerprints.update({k: reports[k]["report_sha256"] for k in expected - fingerprints.keys()})
        results[name] = fingerprints
    return results


def public_checks(selection, elf, stage):
    from preview_iproute2_combined_names import combined_commands
    from preview_iproute2_route_tables import exercise
    from test_iproute2_route_tables import configure
    archive_reports = archive_checks(selection)
    if not archive_reports:
        raise ValueError("no selected owned IPRoute2 engines")
    stage.mkdir()
    reference = read(ARCHIVES)["engines"]["ip"]["comparisons"]["route"]
    route = exercise(elf, stage, reference)
    configure("empty", Path("/etc/iproute2"), Path("/usr/share/iproute2"))
    group = combined_commands(elf, stage, checked=route)
    actual = dict(group, route_table_filters=route["route_table_filters"])
    counts = {field: actual[field] for field in FIELDS}
    previous = read(PUBLIC)
    if any(value != previous[field] for field, value in counts.items()) or group["canonical"] != route["canonical"]:
        raise ValueError("owned IPRoute2 public filters differ from the canonical comparisons")
    extra = {}
    if "prefix_match" in archive_reports.get("ip", {}):
        from test_iproute2_prefix_commands import check
        extra["prefix_filters"] = check(elf)
    if "prefix_match" in archive_reports.get("ss", {}):
        from test_iproute2_ss_prefix_commands import check as check_ss
        extra["ss_prefix_filters"] = check_ss(elf)
    if "protodown" in archive_reports.get("ip", {}):
        from test_iproute2_protodown import public_queries
        extra["protodown_queries"] = public_queries(elf)
    return dict(**extra, engines=archive_reports, comparisons=counts, archive_evidence_sha256=digest(ARCHIVES),
                public_reference_sha256=digest(PUBLIC))
