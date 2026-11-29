#!/usr/bin/env python3
"""Exercise temporary diagnostic names with rustc, then select spans on the same byte layout."""
# SPDX-License-Identifier: 0BSD
import json
from hashlib import sha256
from unittest.mock import patch
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from build_current_foreign_declarations import apply_spans, diagnostic_names, direct_substitute
from build_iproute2_group_route_tables import checked_foreign
from build_selected_foreign_declarations import remove_on_edits, transform
from check_e2fsprogs_dirhash_arrays import source_list_digest
from check_cargo_private_inlines import digest
from promote_owned_route_engines import extends_owned_tables
from verify_c_string_sources import syntax_tool


def main():
    selector = syntax_tool("foreign-declarations")
    with TemporaryDirectory() as scratch:
        crate = Path(scratch)
        (crate / "lib.rs").write_text("mod leaf; mod nested;")
        leaf = crate / "leaf.rs"
        original = b'''extern "C" {
    fn __unused(x: *const u8);
    static __UNUSED_STATIC: *const u8;
    fn __used(x: *const u8);
    fn __collision(x: *const u8);
    fn z_collision(x: *const u8);
    #[link_name = "foreign"]
    fn __attributed(x: *const u8);
    pub fn __public(x: *const u8);
}
pub unsafe fn run(x: *const u8) { __used(x) }
'''
        leaf.write_bytes(original)
        nested = crate / "nested.rs"
        nested.write_text('mod child {}\nextern "C" {\n    fn __nested(x: *const u8);\n}\n')
        inputs = {p.name: digest(p) for p in crate.glob("*.rs")}
        with diagnostic_names(crate, inputs):
            result = subprocess.run(["rustc", "--crate-type", "lib", "--emit=metadata", "-A", "warnings",
                                     "--force-warn", "dead_code", "--error-format=json", "lib.rs"],
                                    cwd=crate, capture_output=True, check=True)
            spans = json.loads(subprocess.check_output([selector], cwd=crate, input=result.stderr))
        if leaf.read_bytes() != original or set(spans) != {"leaf.rs"}:
            raise AssertionError("source restoration or leaf-module filtering failed")
        changes, report = apply_spans(crate, inputs, spans, selector=selector)
        selected = [original[start:end] for start, end in spans["leaf.rs"]]
        # The control name z_collision is itself dead and eligible. Its presence
        # prevents the underscore-prefixed declaration from being probed.
        expected = [b"fn __unused(x: *const u8);", b"static __UNUSED_STATIC: *const u8;",
                    b"fn z_collision(x: *const u8);"]
        if selected != expected or report["raw_pointer_types_removed"] != 3:
            raise AssertionError(f"unexpected selected declarations: {selected}")
        direct_changes, direct_report = direct_substitute(crate, inputs, ["rustc", "--crate-type", "staticlib",
                                                                           "--cap-lints=allow"], selector=selector)
        if direct_changes != changes or direct_report != report:
            raise AssertionError("direct rustc diagnostics selected different declarations")
        # Stage a previously approved declaration before asking rustc to select
        # the rest. Both invocations must restore the exact original files.
        first_edits, first_facts = apply_spans(crate, inputs, {"leaf.rs": spans["leaf.rs"][:1]}, selector=selector)
        staged = dict(inputs, **{k: sha256(v).hexdigest() for k, v in first_edits.items()})
        first = dict(first_facts, control_sha256="original", candidate_sha256="original",
                     parent_sources_sha256=source_list_digest(inputs), candidate_sources_sha256=source_list_digest(staged),
                     compiler_selected_sources=len(inputs))
        def diagnose(c, sources):
            return direct_substitute(c, sources, ["rustc", "--crate-type", "lib"], selector=selector)
        with patch("build_current_foreign_declarations.SELECTOR", selector):
            combined, receipt = transform(crate, inputs, first, diagnose)
            if combined != changes or receipt["diagnostic_sources_sha256"] != source_list_digest(staged):
                raise AssertionError("selected compiler sources or combined declarations differ")
            if receipt["selected_foreign_declarations"]["declarations_removed"] != 2 or receipt["raw_pointer_types_removed"] != 3:
                raise AssertionError("overlapping declaration counted twice")
            edits, stage = remove_on_edits(crate, inputs, first_edits, first_facts["raw_pointer_types_removed"], diagnose)
            assert edits == combined and stage.pop("raw_pointer_types_removed") == receipt["raw_pointer_types_removed"]
            assert checked_foreign(stage)["report_sha256"]
            parent = dict(group_helper_sha256="fixture", candidate_sources_sha256=source_list_digest(staged),
                          raw_pointer_types_removed=first_facts["raw_pointer_types_removed"])
            later = dict(parent, route_foreign_declarations=stage, raw_pointer_types_removed=3)
            assert extends_owned_tables(later, parent)
            assert not extends_owned_tables(later, dict(parent, candidate_sources_sha256="different"))
            assert not extends_owned_tables(dict(later, raw_pointer_types_removed=4), parent)
            if leaf.read_bytes() != original:
                raise AssertionError("selected diagnostic compile did not restore its parent")
            wrong = dict(first, candidate_sources_sha256="incorrect")
            try:
                transform(crate, inputs, wrong, diagnose)
            except ValueError:
                pass
            else:
                raise AssertionError("accepted a different compiler parent")
        leaf.write_bytes(changes["leaf.rs"])
        subprocess.run(["rustc", "--crate-type", "lib", "--emit=metadata", "-A", "warnings", "lib.rs"],
                       cwd=crate, check=True)
    print("Compiler spans, source restoration, exclusions and the rebuilt library passed")


if __name__ == "__main__":
    main()
