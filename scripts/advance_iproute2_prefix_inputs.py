#!/usr/bin/env python3
"""Refresh prefix projections by replaying only IPRoute2 archives whose selected compiler inputs changed."""
# SPDX-License-Identifier: GPL-2.0-only
import argparse
import errno
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from build_checked_errno import replay
from build_iproute2_group_route_tables import transform as owned_tables
from check_e2fsprogs_dirhash_arrays import source_list_digest
from iproute2_prefix_match import ORIGINAL, rewrite
from prune_private_inlines import POINTER
from qualify_unused_type_batch import replay_selected_modules
from verify_c_string_sources import census_scanners
from verify_unused_type_rebase import ROOT, digest, read, write_result


def project(control, key, selected):
    prior = selected["pilot"] if selected else {}
    if selected:
        folder = ROOT / selected["directory"]
        if prior["archive"] != key or read(folder / "pilot.json") != prior or digest(folder / Path(key).name) != prior["candidate_sha256"]:
            raise ValueError(f"cold archive differs from its compiler receipt for {key}")
    ranking = None
    projection = None

    def visit(crate, sources):
        nonlocal ranking, projection
        def original(name):
            return (crate / name).read_bytes()
        edits = replay_selected_modules(sources, original, prior) if prior else {}
        hashes = dict(sources)
        hashes.update({k: sha256(v).hexdigest() for k, v in edits.items()})
        selected_sha = source_list_digest(hashes)
        if prior and selected_sha != prior["candidate_sources_sha256"]:
            raise ValueError(f"compiler-source selection differs for {key}")
        gains = {}
        for name in sources:
            if not name.endswith("/lib/utils.rs"):
                continue
            source = edits[name] if name in edits else original(name)
            updated = rewrite(source)
            if updated is None:
                continue
            if ranking is not None:
                raise ValueError(f"multiple eligible prefix matchers in {key}")
            gains["prefix_match"] = len(POINTER.findall(source)) - len(POINTER.findall(updated))
            if gains["prefix_match"] != 6:
                raise ValueError("unexpected prefix type count")
            ranking = dict(module=name, source_sha256=hashes[name], gain=gains["prefix_match"])
            hashes[name] = sha256(updated).hexdigest()
        if ranking is not None:
            if "group_helper_sha256" not in prior:
                name, = (n for n in sources if Path(n).name == "rt_names.rs")
                source = edits[name] if name in edits else original(name)
                updated, _ = owned_tables(source)
                gains["owned_tables"] = len(POINTER.findall(source)) - len(POINTER.findall(updated))
                hashes[name] = sha256(updated).hexdigest()
            projection = dict(selected_sources_sha256=selected_sha, final_sources_sha256=source_list_digest(hashes),
                              modules=len(sources), gains=gains, expected_total=prior.get("raw_pointer_types_removed", 0) + sum(gains.values()))
        return edits, {}

    observed = replay(control, key, transform=visit)
    if prior and (observed["parent_sources_sha256"] != prior["parent_sources_sha256"]
                  or observed["candidate_sources_sha256"] != prior["candidate_sources_sha256"]
                  or observed["control_sha256"] != prior["control_sha256"]):
        raise ValueError(f"archive replay differs from the pinned parent for {key}")
    return ranking, projection


def advance(control, previous, current, census, ranking, inputs, output):
    old, new = read(previous), read(current)
    before, report, proof = read(ranking), read(inputs), read(census)
    control_sha = digest(control)
    if (old["parent_link_sha256"] != control_sha or new["parent_link_sha256"] != control_sha
            or report["control_sha256"] != control_sha or proof["compiler_control_sha256"] != control_sha
            or proof["selection_sha256"] != digest(current) or proof["counts"] != new["counts"]
            or before["selection_sha256"] != digest(previous) or report["selection_sha256"] != digest(previous)
            or before["original_sha256"] != ORIGINAL or report["ranking_sha256"] != digest(ranking)
            or report["archives"].keys() != before["archives"].keys()):
        raise ValueError("prefix reports and compiler census must identify the pinned selections and control")
    keys = {k for k in read(control)["source_library_sha256"] if Path(k).parts[2] == "iproute2-7.3.0"}
    if not keys or not before["archives"].keys() <= keys:
        raise ValueError("ranked engines differ from the physical control")
    ranks, projected = before["archives"].copy(), report["archives"].copy()
    with census_scanners():
        for key in sorted(keys):
            left, right = old["archives"].get(key), new["archives"].get(key)
            if (left or {}).get("pilot") == (right or {}).get("pilot"):
                continue
            row, source = project(control, key, right)
            if row is None:
                ranks.pop(key, None)
                projected.pop(key, None)
            else:
                ranks[key], projected[key] = row, source
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp) / "reports"
        stage.mkdir()
        next_rank = dict(before, archives=ranks, selection_sha256=proof["selection_sha256"],
                         parent_occurrences=new["counts"]["all"]["after"])
        write_result(stage / "ranking.json", next_rank)
        write_result(stage / "inputs.json", dict(report, archives=projected, ranking_sha256=digest(stage / "ranking.json"),
                                                 selection_sha256=proof["selection_sha256"]))
        try:
            stage.rename(output)
        except OSError as error:
            if error.errno not in (errno.EEXIST, errno.ENOTEMPTY):
                raise
            if any(digest(output / f.name) != digest(f) for f in stage.iterdir()):
                raise ValueError("output already holds a different routing projection") from error


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "previous", "current", "census", "ranking", "inputs", "output"):
        cli.add_argument(name, type=Path)
    advance(**vars(cli.parse_args()))
