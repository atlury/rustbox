#!/usr/bin/env python3
"""Exercise grouped routing archive selection with a prior independently changed engine."""
# SPDX-License-Identifier: GPL-2.0-only
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from qualify_iproute2_prefix_batch import digest, link_inputs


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
    rejected(lambda: link_inputs(control, previous, report, dict(list(archives.items())[:1])), "complete ranked")
    prior["ip"]["pilot"]["candidate_sources_sha256"] = "other"
    previous.write_text(json.dumps(base))
    rejected(lambda: link_inputs(control, previous, report, archives), "independently changed")
    control.write_text("other")
    rejected(lambda: link_inputs(control, previous, report, archives), "compiler control")
