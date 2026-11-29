#!/usr/bin/env python3
"""Exercise grouped routing archive selection with a prior independently changed engine."""
# SPDX-License-Identifier: GPL-2.0-only
from contextlib import ExitStack
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from advance_iproute2_prefix_inputs import advance
from iproute2_prefix_match import ORIGINAL
from check_iproute2_prefix_inputs import check_qualification, compare_inputs, reuse_qualified
from qualify_iproute2_prefix_batch import digest, link_inputs, qualify


def rejected(action, reason):
    try:
        action()
    except ValueError as error:
        assert reason in str(error), error
    else:
        raise AssertionError(reason)


with TemporaryDirectory() as temp:
    root = Path(temp)
    control = root / "control.json"
    control.write_text("{}")
    previous = root / "selection.json"
    prior = {"untouched": {"pilot": {"candidate_sources_sha256": "elsewhere"}}}
    report = {"control_sha256": digest(control), "archives": {}}
    base = {"parent_link_sha256": digest(control), "archives": prior}
    expected = {"untouched": prior["untouched"]["pilot"]}
    archives = {}
    for engine, changed in (("ip", True), ("ss", False)):
        folder = root / engine
        folder.mkdir()
        archive = folder / ("lib" + engine + ".a")
        archive.write_bytes(engine.encode())
        checksum = digest(archive)
        archives[archive] = checksum
        pilot = {"archive": engine, "control_sha256": "original" if changed else checksum,
                 "candidate_sha256": checksum, "candidate_sources_sha256": engine + "-final"}
        (folder / "pilot.json").write_text(json.dumps(pilot))
        prior[engine] = {"pilot": {"candidate_sources_sha256": engine + "-prior"}}
        report["archives"][engine] = {"selected_sources_sha256": engine + "-prior",
                                      "final_sources_sha256": engine + "-final"}
        expected[engine] = pilot
    previous.write_text(json.dumps(base))
    flags, selected = link_inputs(control, previous, report, archives)
    assert flags == ["--replace", root / "ip", "--identical", root / "ss"]
    assert selected == expected
    # Compilation can overlap the last engine tests, but final evidence still requires their receipts.
    inputs = root / "sources.json"
    inputs.write_text(json.dumps(report))
    rank = root / "rank.json"
    output = root / "group"
    with ExitStack() as stack:
        def stub(name, **kwargs):
            return stack.enter_context(patch("qualify_iproute2_prefix_batch." + name, **kwargs))
        checked = stub("check_archives", return_value=archives)
        stub("check_reads")
        run = stub("subprocess.run")
        stub("checked_executable", return_value=({k: {"pilot": v} for k, v in expected.items()}, {}))
        qualify(control, previous, root / "link.log", inputs, rank, root, output, prepare_link=True)
        checked.assert_called_once_with(report, rank, root, built_only=True)
        run.assert_called_once()
        assert not (output / "batch.json").exists()
        checked.side_effect = ValueError("missing engine qualification")
        rejected(lambda: qualify(control, previous, root / "link.log", inputs, rank, root, output),
                 "missing engine qualification")
        checked.assert_called_with(report, rank, root, built_only=False)
        run.assert_called_once()
    rejected(lambda: link_inputs(control, previous, report, dict(list(archives.items())[:1])), "complete ranked")
    prior["ip"]["pilot"]["candidate_sources_sha256"] = "other"
    previous.write_text(json.dumps(base))
    rejected(lambda: link_inputs(control, previous, report, archives), "independently changed")
    control.write_text("other")
    rejected(lambda: link_inputs(control, previous, report, archives), "compiler control")

    pilot = {"route_prefix_match": {}, "protodown_helper_sha256": "helper"}
    oracle = {"report_sha256": "oracle"}
    checks = {"prefix_match": oracle}
    for kind in ("group", "route", "protodown"):
        path = root / f"ip-{kind}.json"
        path.write_text(kind)
        checks[kind] = {"report_sha256": digest(path)}
    receipt = {"archive": pilot, "link_sha256": "control", "checks": checks}
    with patch("check_iproute2_prefix_inputs.checked_oracle", return_value=oracle):
        check_qualification(root, "ip", pilot, receipt, "control")
        partial = dict(receipt, checks={k: v for k, v in checks.items() if k != "protodown"})
        rejected(lambda: check_qualification(root, "ip", pilot, partial, "control"), "canonical checks")
        (root / "ip-route.json").write_text("stale")
        rejected(lambda: check_qualification(root, "ip", pilot, receipt, "control"), "comparison results")

    row = {"final_sources_sha256": "ip-final", "gains": {"prefix_match": 6}}
    old = {"selection_sha256": "before", "control_sha256": "control", "archives": {"ip": row, "ss": row}}
    new = dict(old, selection_sha256="after", archives={"ip": row, "ss": dict(row, final_sources_sha256="ss-new")})
    diff = compare_inputs(old, new)
    assert diff["reusable"] == ["ip"]
    assert diff["rebuild"] == {"ss": {"previous": "ip-final", "current": "ss-new", "projected_removals": 6}}
    smaller = compare_inputs(old, dict(new, archives={"ip": row}))
    assert smaller["absent_from_current_rank"] == ["ss"] and smaller["reusable"] == ["ip"]
    larger = compare_inputs(old, dict(new, archives={**new["archives"], "dcb": row}))
    assert larger["rebuild"]["dcb"]["previous"] is None
    assert compare_inputs(old, dict(new, archives={}))["absent_from_current_rank"] == ["ip", "ss"]
    rejected(lambda: compare_inputs(old, dict(new, control_sha256="other")), "same control")

    old = dict(old, archives={"libip_audit.a": row, "libss_audit.a": row, "libtc_audit.a": row})
    new = dict(old, archives={**old["archives"], "libss_audit.a": dict(row, final_sources_sha256="ss-new")})
    (root / "ip.json").write_text("{}")
    (root / "ss.json").write_text("{}")
    with patch("check_iproute2_prefix_inputs.check_archives", return_value={}) as validate:
        reuse_qualified(old, new, rank, root, root / "collection", None)
        validate.assert_called_once_with(new, rank, root, names=["ip"])

    key = "work/analysis/iproute2-7.3.0/libip.a"
    control.write_text(json.dumps({"source_library_sha256": {key: "archive"}}))
    counts = {"all": {"after": 60}}
    previous.write_text(json.dumps({"archives": {}, "counts": counts, "parent_link_sha256": digest(control)}))
    census, ranking, inputs = (root / (n + ".json") for n in ("census", "ranking", "inputs"))
    census.write_text(json.dumps({"selection_sha256": digest(previous), "compiler_control_sha256": digest(control),
                                  "counts": counts}))
    ranking.write_text(json.dumps({"selection_sha256": digest(previous), "original_sha256": ORIGINAL,
                                   "archives": {key: {}}, "parent_occurrences": 60}))
    inputs.write_text(json.dumps({"control_sha256": digest(control), "selection_sha256": digest(previous),
                                 "ranking_sha256": digest(ranking), "archives": {key: {}}}))
    args = (control, previous, previous, census, ranking, inputs, root / "projected")
    with patch("advance_iproute2_prefix_inputs.census_scanners"), patch("advance_iproute2_prefix_inputs.project") as project:
        advance(*args)
        advance(*args)
        project.assert_not_called()
        saved = args[-1] / "inputs.json"
        saved.write_text("occupied")
        rejected(lambda: advance(*args), "different routing projection")
        assert saved.read_text() == "occupied"
