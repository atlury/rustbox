#!/usr/bin/env python3
"""Apply ranked FFI cleanups in order and build each selected archive from the final source bytes."""
# SPDX-License-Identifier: 0BSD
import argparse
from hashlib import sha256
import json
import re
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory

from build_checked_errno import replay
from build_scalar_alias_chains import NAME, SHARED, STATICS, scanner_field, transform as share
from cargo_archive_pilot import compile_mounted_sources, stage_selected_archive
from cargo_source_parent import cargo_origin, direct_crate
from check_cargo_private_inlines import ROOT, digest, layout
from check_e2fsprogs_dirhash_arrays import source_list_digest
from direct_source_pair import build_pair, direct_receipt, mounted_pair
from prune_private_inlines import POINTER
from qualify_iproute2_combined_names import write_result
from qualify_unused_type_batch import replay_selected_modules
from verify_c_string_sources import syntax_tool

ORDER = (NAME, SHARED, STATICS)
NATIVE_LITERALS = "c-string-literals"
LEGACY_LITERALS = "legacy-c-string-literals"
STDIO_LAYOUT = "shared-stdio-layout"
LEAF_LAYOUTS = "shared-leaf-layouts"
E2FS_OS_NAMES = "e2fs-os-names"
E2FS_DIRENT_TAIL = "e2fs-dirent-tail"
E2FS_DX_COUNTLIMIT = "e2fs-dx-countlimit"
E2FS_ACL = "e2fs-acl-bytes"
E2FS_XATTR_ENTRIES = "e2fs-xattr-entries"
INETUTILS_USAGE = "inetutils-argp-usage"
BOUNDED_CMSG = "bounded-cmsg-next"
SOCKET_LAYOUTS = "shared-socket-layouts"
CURL_FORM = "curl-form-layouts"
PACKAGE_EXPORTS = "package-private-exports"
HELP_NODES = "coreutils-help-nodes"
DEAD_BLOCKS = "dead-pointer-blocks"
OPTION_BOUNDS = "coreutils-option-bounds"
EXCLUSIVE_OPTIONS = "util-linux-exclusive-options"
ARGP_COLUMNS = "inetutils-help-columns"
ARGP_INPUT = "inetutils-argp-input"
BASENAME = "gnulib-basename"
ARGP_SHORT = "gnulib-argp-short"
CTYPE_VALUES = "glibc-ctype-values"
VERSION_AUTHORS = "gnulib-version-authors"
LONGOPT = "util-linux-bounded-longopt"
GETOPT_EXCHANGE = "gnulib-getopt-exchange"
ASCII_CASE = "util-linux-ascii-case"
UNUSED_LAYOUTS = "post-unused-c-types"
RECIPE = ".rustbox-ffi-pass-selection.json"
MARKER = ".rustbox-ffi-cohort"


class NoReduction(ValueError):
    pass


def literal_pass(release, key):
    from legacy_checked_c_strings import MODE
    origin = cargo_origin(release, key)
    crate = direct_crate(origin) or layout(origin)[0]
    config = (ROOT / crate / "rust-toolchain.toml").read_text()
    channels = re.findall(r'^\s*channel\s*=\s*"([^"]+)"', config, re.MULTILINE)
    if len(channels) != 1:
        raise ValueError(f"expected one pinned Rust toolchain for {key}")
    if channels[0] == MODE:
        return LEGACY_LITERALS
    version = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", channels[0])
    if not version or tuple(map(int, version.groups())) < (1, 77, 0):
        raise ValueError(f"unrecognized native C-string compiler for {key}: {channels[0]}")
    return NATIVE_LITERALS


def run_pass(view, hashes, name):
    if name == UNUSED_LAYOUTS:
        from build_unused_c_types import substitute
        return substitute(view, hashes)
    if name == LONGOPT:
        from util_linux_longopt import substitute
        return substitute(view, hashes)
    if name == VERSION_AUTHORS:
        from gnulib_version_authors import substitute
        return substitute(view, hashes)
    if name == CTYPE_VALUES:
        from glibc_ctype_values import substitute
        return substitute(view, hashes)
    if name == ARGP_SHORT:
        from gnulib_argp_short import substitute
        return substitute(view, hashes)
    if name == BASENAME:
        from gnulib_basename import substitute
        return substitute(view, hashes)
    if name == ARGP_INPUT:
        from inetutils_argp_input import substitute
        return substitute(view, hashes)
    if name == ARGP_COLUMNS:
        from inetutils_help_columns import substitute
        return substitute(view, hashes)
    if name == GETOPT_EXCHANGE:
        from gnulib_getopt_exchange import substitute
        return substitute(view, hashes)
    if name == ASCII_CASE:
        from util_linux_ascii_case import substitute
        return substitute(view, hashes)
    if name == EXCLUSIVE_OPTIONS:
        from util_linux_exclusive import substitute
        return substitute(view, hashes)
    if name == OPTION_BOUNDS:
        from coreutils_option_bounds import substitute
        return substitute(view, hashes)
    if name == DEAD_BLOCKS:
        from rank_dead_pointer_blocks import substitute
        return substitute(view, hashes)
    if name == HELP_NODES:
        from coreutils_help_node import substitute
        return substitute(view, hashes)
    if name == PACKAGE_EXPORTS:
        from package_private_exports import substitute
        return substitute(view, hashes)
    if name == CURL_FORM:
        from share_curl_form_layouts import substitute
        return substitute(view, hashes)
    if name == SOCKET_LAYOUTS:
        from share_socket_message_layouts import substitute
        return substitute(view, hashes)
    if name == BOUNDED_CMSG:
        from bounded_cmsg_next import substitute
        return substitute(view, hashes)
    if name == INETUTILS_USAGE:
        from inetutils_argp_usage import substitute
        return substitute(view, hashes)
    if name == E2FS_XATTR_ENTRIES:
        from e2fsprogs_xattr_entries import substitute
        return substitute(view, hashes)
    if name == E2FS_ACL:
        from e2fsprogs_acl_bytes import substitute
        return substitute(view, hashes)
    if name == E2FS_DX_COUNTLIMIT:
        from e2fsprogs_dirent_tail import substitute
        return substitute(view, hashes, dx_countlimit=True)
    if name == E2FS_DIRENT_TAIL:
        from e2fsprogs_dirent_tail import substitute
        return substitute(view, hashes)
    if name == E2FS_OS_NAMES:
        from e2fsprogs_os_names import substitute
        return substitute(view, hashes)
    if name == LEAF_LAYOUTS:
        from collections import Counter
        from build_leaf_layout_pilot import substitute
        from rank_leaf_c_layouts import leaf_layouts
        from rank_selected_leaf_layouts import select
        counts = Counter()
        for module in hashes:
            counts.update(leaf_layouts((view / module).read_bytes()))
        layouts = select(counts)
        if not layouts:
            return {}, dict(leaf_layouts={}, raw_pointer_types_removed=0)
        return substitute(view, hashes, layouts, scanner=syntax_tool("leaf-layouts"))
    if name == STDIO_LAYOUT:
        from build_shared_stdio_pilot import substitute
        return substitute(view, hashes)
    if name in (NATIVE_LITERALS, LEGACY_LITERALS):
        import legacy_checked_c_strings as legacy
        from build_c_string_literal_pilot import rewrite
        edits, facts = rewrite(view, hashes, syntax_tool(NATIVE_LITERALS),
                               legacy.MODE if name == LEGACY_LITERALS else None, reuse_legacy=True)
        # Linux and the host use different executables. Both independently check
        # every literal's contents and reproduce the final Rust source digest.
        del facts["syntax_tool_sha256"]
        facts["syntax_source_sha256"] = digest(ROOT / "tools/private-inlines/src/bin/c-string-literals.rs")
        return edits, facts
    try:
        return share(view, hashes, syntax_tool(name), name=name)
    except ValueError as error:
        if str(error) != "no repeated eligible libc interfaces in this crate":
            raise
        return {}, {scanner_field(name): digest(ROOT / "tools/private-inlines/src/bin" / (name + ".rs")),
                    "raw_pointer_types_removed": 0}


def transform(crate, sources, parent, order):
    if (not order or list(order) != [name for name in (*ORDER, PACKAGE_EXPORTS, NATIVE_LITERALS, LEGACY_LITERALS, STDIO_LAYOUT, LEAF_LAYOUTS, E2FS_OS_NAMES, E2FS_DIRENT_TAIL, E2FS_DX_COUNTLIMIT, E2FS_ACL, E2FS_XATTR_ENTRIES, BOUNDED_CMSG, SOCKET_LAYOUTS, CURL_FORM, HELP_NODES, EXCLUSIVE_OPTIONS, ASCII_CASE, LONGOPT, DEAD_BLOCKS, OPTION_BOUNDS, INETUTILS_USAGE, GETOPT_EXCHANGE, ARGP_COLUMNS, ARGP_INPUT, BASENAME, ARGP_SHORT, CTYPE_VALUES, VERSION_AUTHORS, UNUSED_LAYOUTS) if name in order]
            or (NATIVE_LITERALS in order and LEGACY_LITERALS in order)):
        raise ValueError("unexpected FFI pass order")
    if CTYPE_VALUES in order and parent and "group_helper_sha256" in parent:
        raise ValueError("glibc table changes on owned IPRoute2 inputs need per-engine route qualification")
    if DEAD_BLOCKS in order and parent and "group_helper_sha256" in parent:
        raise ValueError("owned IPRoute2 inputs need per-engine route qualification")
    if SOCKET_LAYOUTS in order and parent and "group_helper_sha256" in parent:
        raise ValueError("owned IPRoute2 inputs need per-engine route qualification")
    if UNUSED_LAYOUTS in order and parent and "group_helper_sha256" in parent:
        raise ValueError("unused layouts on owned IPRoute2 inputs need per-engine route qualification")
    if STDIO_LAYOUT in order and parent and "group_helper_sha256" in parent:
        raise ValueError("shared stdio on owned IPRoute2 inputs needs per-engine route qualification")
    if LEAF_LAYOUTS in order and parent and "group_helper_sha256" in parent:
        raise ValueError("leaf layouts on owned IPRoute2 inputs need per-engine route qualification")
    if BOUNDED_CMSG in order and parent and "group_helper_sha256" in parent:
        raise ValueError("ancillary-message changes on owned IPRoute2 inputs need per-engine route qualification")
    changed = {}
    if parent:
        changed = replay_selected_modules(sources, lambda m: (crate / m).read_bytes(), parent)

    hashes = dict(sources)
    passes = {}
    original_counts = {}
    with TemporaryDirectory() as scratch:
        view = Path(scratch)
        for module, sha in sources.items():
            rel = Path(module)
            if rel.is_absolute() or ".." in rel.parts:
                raise ValueError("invalid compiler input path")
            original = (crate / rel).read_bytes()
            if sha256(original).hexdigest() != sha:
                raise ValueError(f"compiler input changed for {module}")
            original_counts[module] = len(POINTER.findall(original))
            data = changed.get(module, original)
            target = view / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            hashes[module] = sha256(data).hexdigest()
        before = source_list_digest(hashes)
        if parent and before != parent["candidate_sources_sha256"]:
            raise ValueError("initial FFI sources differ from the selected parent")
        for name in order:
            edits, facts = run_pass(view, hashes, name)
            local_delta = 0
            for module, data in edits.items():
                target = view / module
                old = target.read_bytes()
                if sha256(old).hexdigest() != hashes[module]:
                    raise ValueError("pass read different intermediate sources")
                local_delta += len(POINTER.findall(old)) - len(POINTER.findall(data))
                target.write_bytes(data)
                changed[module] = data
                hashes[module] = sha256(data).hexdigest()
            after = source_list_digest(hashes)
            if facts["raw_pointer_types_removed"] != local_delta:
                raise ValueError("actual pass delta differs from the scanner")
            passes[name] = dict(facts=facts, before=before, after=after)
            before = after
    total = sum(original_counts[m] - len(POINTER.findall(data)) for m, data in changed.items())
    previous = parent["raw_pointer_types_removed"] if parent else 0
    if total != previous + sum(item["facts"]["raw_pointer_types_removed"] for item in passes.values()):
        raise ValueError("combined pointer recount differs from the ordered passes")
    from glibc_ctype_values import removes_table_reads
    if total < previous or (total == previous and not removes_table_reads(passes)):
        raise NoReduction("selected sources already contain all applicable FFI cleanups")
    result = dict(ffi_order=list(order), ffi_passes=passes, raw_pointer_types_removed=total)
    if parent:
        result["ffi_parent"] = parent
        for field in ("bounded_parser", "bounded_cmp"):
            if field in parent:
                result[field] = parent[field]
    return changed, result


def read(path):
    return json.loads(path.read_bytes())


def build(link, key, parent, order, output=None, *, reuse=()):
    release = read(link)
    if PACKAGE_EXPORTS in order:
        from package_private_exports import measured_source
        if not parent:
            raise ValueError("private package exports require the measured compiler archive")
        measured_source(parent["candidate_sources_sha256"], key=key, archive_hash=parent["candidate_sha256"])
    if CURL_FORM in order and Path(key).parts[2] != "curl-8.23.0":
        raise ValueError("public libcurl forms require the libcurl archive")
    if INETUTILS_USAGE in order and Path(key).parts[2] != "inetutils-2.8":
        raise ValueError("GNU argp usage traversal requires an Inetutils archive")
    if E2FS_XATTR_ENTRIES in order and Path(key).parts[2] != "e2fsprogs-1.47.4":
        raise ValueError("the bounded attribute walker requires E2fsprogs")
    if E2FS_ACL in order and Path(key).parts[2] != "e2fsprogs-1.47.4":
        raise ValueError("ACL byte codecs require an E2fsprogs archive")
    if E2FS_DX_COUNTLIMIT in order and Path(key).parts[2] != "e2fsprogs-1.47.4":
        raise ValueError("bounded directory-index counts require E2fsprogs")
    if E2FS_DIRENT_TAIL in order and Path(key).parts[2] != "e2fsprogs-1.47.4":
        raise ValueError("bounded directory walks require an E2fsprogs archive")
    if VERSION_AUTHORS in order:
        from gnulib_version_authors import SOURCES
        if Path(key).parts[2] not in SOURCES:
            raise ValueError("GNU author formatting requires a reviewed version-etc source")
    if ARGP_SHORT in order:
        from gnulib_argp_short import PACKAGES
        if Path(key).parts[2] not in PACKAGES:
            raise ValueError("GNU short-option checks require a reviewed argp header")
    if BASENAME in order:
        from test_gnulib_basename import PACKAGES
        if Path(key).parts[2] not in PACKAGES:
            raise ValueError("bounded GNU path traversal requires a reviewed GNU package")
    if ARGP_INPUT in order and Path(key).parts[2] != "inetutils-2.8":
        raise ValueError("argp input lookup requires GNU Inetutils")
    if ARGP_COLUMNS in order and Path(key).parts[2] != "inetutils-2.8":
        raise ValueError("GNU help-column validation requires Inetutils")
    if GETOPT_EXCHANGE in order:
        from test_gnulib_getopt_exchange import PACKAGES
        if Path(key).parts[2] not in PACKAGES:
            raise ValueError("bounded getopt permutation requires a measured GNU package")
    if LONGOPT in order and Path(key).parts[2] != "util-linux-2.42.4":
        raise ValueError("bounded option-name tables require util-linux")
    if ASCII_CASE in order and Path(key).parts[2] != "util-linux-2.42.4":
        raise ValueError("C-locale byte comparison requires a util-linux archive")
    if EXCLUSIVE_OPTIONS in order and Path(key).parts[2] != "util-linux-2.42.4":
        raise ValueError("exclusive-option borrowing requires a util-linux archive")
    if (HELP_NODES in order or OPTION_BOUNDS in order) and Path(key).parts[2] != "coreutils-9.12":
        raise ValueError("GNU Coreutils help transformations require a Coreutils archive")
    if parent and (parent["archive"] != key or parent["control_sha256"] != release["source_library_sha256"][key]):
        raise ValueError("FFI parent belongs to another archive")
    direct = direct_crate(cargo_origin(release, key)) is not None
    def apply(crate, sources):
        return transform(crate, sources, parent, order)
    def proof():
        return direct_receipt(link, key, apply) if direct else replay(link, key, transform=apply)
    row = proof()
    if output is None:
        return row
    if output.exists():
        raise FileExistsError(output)
    recipe = {"parent": parent, "order": order}
    def prepare(folder):
        with (folder / RECIPE).open("x") as stream:
            json.dump(recipe, stream)
    with TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp) / "archive"
        fields = ("archive", "control_sha256", "compiler_selected_sources", "parent_sources_sha256", "candidate_sources_sha256",
                  "cargo_archive", "rustc_archive")
        for folder in reuse:
            known = read(folder / "pilot.json")
            if all(known.get(f) == row.get(f) for f in fields):
                archive = folder / Path(key).name
                if digest(archive) != known["candidate_sha256"]:
                    raise ValueError("cached archive failed its checksum")
                stage.mkdir()
                copyfile(archive, stage / archive.name)
                write_result(stage / "pilot.json", dict(**row, candidate_sha256=known["candidate_sha256"]))
                break
        else:
            if direct:
                build_pair(link, stage, key, Path(__file__).name, ["--direct", key], apply, prepare_stage=prepare, host_receipt=row)
            else:
                stage_selected_archive(link, stage, key, MARKER, Path(__file__).name, prepare_crate=prepare, linux_scratch=True)
        result = read(stage / "pilot.json")
        if result != {**row, "candidate_sha256": digest(stage / Path(key).name)}:
            raise ValueError("combined cold compiler receipt differs from the independent source replay")
        stage.rename(output)
    return result


def ranked_inputs(link, rankings):
    if len(rankings) != len(ORDER):
        raise ValueError("supply the scalar, shared-layout and static rankings in that order")
    by_key = {}
    for name, path in zip(ORDER, rankings):
        rank = read(path)
        if (rank["link_sha256"] != digest(link)
                or rank["scanner_source_sha256"] != digest(ROOT / "tools/private-inlines/src/bin/scalar-ffi.rs")
                or rank[scanner_field(name)] != digest(ROOT / "tools/private-inlines/src/bin" / (name + ".rs"))):
            raise ValueError(f"incorrect control or {name} ranking")
        for key, count in rank["archives"].items():
            if count:
                by_key.setdefault(key, {})[name] = count
    return by_key


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mounted", type=Path)
    parser.add_argument("--direct")
    parser.add_argument("--link", type=Path)
    parser.add_argument("--selection", type=Path)
    parser.add_argument("--ranking", type=Path, action="append", default=[])
    parser.add_argument("--archive")
    parser.add_argument("--c-string-literals", action="store_true", help="also convert remaining byte-string casts on the selected compiler sources")
    parser.add_argument("--coreutils-option-bounds", action="store_true", help="bound the byte traversal used for GNU option highlighting")
    parser.add_argument("--inetutils-argp-input", action="store_true")
    parser.add_argument("--inetutils-help-columns", action="store_true")
    parser.add_argument("--glibc-ctype-values", action="store_true", help="replace generated glibc classification and case table reads")
    parser.add_argument("--gnulib-getopt-exchange", action="store_true")
    parser.add_argument("--util-linux-ascii-case", action="store_true")
    parser.add_argument("--util-linux-exclusive-options", action="store_true")
    parser.add_argument("--dead-pointer-blocks", action="store_true", help="remove unused unit block bodies in constant-false C expansions")
    parser.add_argument("--post-unused-c-types", action="store_true", help="remove closed unused C layouts after the selected source edits")
    parser.add_argument("--coreutils-help-nodes", action="store_true", help="replace the GNU Info node table in canonical Coreutils help functions")
    parser.add_argument("--e2fs-xattr-entries", action="store_true", help="use checked offsets for E2fsprogs attribute header walks")
    parser.add_argument("--e2fs-acl-bytes", action="store_true", help="use checked byte slices for E2fsprogs ACL conversion")
    parser.add_argument("--package-private-exports", action="store_true", help="remove source-closed, linker-discarded package definitions")
    parser.add_argument("--curl-form-layouts", action="store_true", help="share the measured public curl form and header-list ABI types")
    parser.add_argument("--shared-socket-layouts", action="store_true", help="share matching Linux socket message and vector layouts")
    parser.add_argument("--shared-stdio-layout", action="store_true", help="share the verified glibc FILE definitions remaining after earlier passes")
    parser.add_argument("--shared-leaf-layouts", action="store_true", help="share remaining unambiguous C leaf structs after the earlier passes")
    parser.add_argument("--e2fs-dx-countlimit", action="store_true", help="bound the ext directory index count and limit reads")
    parser.add_argument("--e2fs-dirent-tail", action="store_true", help="bound E2fsprogs directory-record traversal")
    parser.add_argument("--e2fs-os-names", action="store_true", help="use the bounded E2fsprogs OS-name catalogue")
    parser.add_argument("--bounded-cmsg", action="store_true", help="use the bounded glibc ancillary-message iterator")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--reuse", type=Path, action="append", default=[])
    args = parser.parse_args()
    if args.mounted:
        def apply(crate, sources):
            recipe = read(crate / RECIPE)
            return transform(crate, sources, recipe["parent"], recipe["order"])
        compile_mounted_sources(args.mounted, apply, MARKER, allow_identical=True)
    elif args.direct:
        folder = Path("/trial")
        recipe = read(folder / RECIPE)
        mounted_pair(folder / "release.json", folder / "result", args.direct,
                     lambda c,s: transform(c,s,recipe["parent"],recipe["order"]), allow_identical=True)
    elif args.link and args.archive:
        parent = read(args.selection)["archives"].get(args.archive, {}).get("pilot") if args.selection else None
        passes = list(ranked_inputs(args.link, args.ranking).get(args.archive, {})) if args.ranking else []
        if args.package_private_exports or args.shared_stdio_layout or args.shared_leaf_layouts or args.e2fs_os_names or args.e2fs_dirent_tail or args.e2fs_dx_countlimit or args.e2fs_acl_bytes or args.e2fs_xattr_entries or args.bounded_cmsg or args.shared_socket_layouts or args.curl_form_layouts or args.coreutils_help_nodes or args.util_linux_exclusive_options or args.util_linux_ascii_case or args.gnulib_getopt_exchange or args.inetutils_help_columns or args.inetutils_argp_input or args.dead_pointer_blocks or args.coreutils_option_bounds or args.glibc_ctype_values or args.post_unused_c_types:
            from qualify_ffi_cohort import remaining_passes
            passes = remaining_passes(parent, passes)
        if args.package_private_exports:
            passes.append(PACKAGE_EXPORTS)
        if args.c_string_literals:
            passes.append(literal_pass(read(args.link), args.archive))
        if args.shared_stdio_layout:
            passes.append(STDIO_LAYOUT)
        if args.shared_leaf_layouts:
            passes.append(LEAF_LAYOUTS)
        if args.e2fs_os_names:
            passes.append(E2FS_OS_NAMES)
        if args.e2fs_dirent_tail:
            passes.append(E2FS_DIRENT_TAIL)
        if args.e2fs_dx_countlimit:
            passes.append(E2FS_DX_COUNTLIMIT)
        if args.e2fs_acl_bytes:
            passes.append(E2FS_ACL)
        if args.e2fs_xattr_entries:
            passes.append(E2FS_XATTR_ENTRIES)
        if args.bounded_cmsg:
            passes.append(BOUNDED_CMSG)
        if args.shared_socket_layouts:
            passes.append(SOCKET_LAYOUTS)
        if args.curl_form_layouts:
            passes.append(CURL_FORM)
        if args.coreutils_help_nodes:
            passes.append(HELP_NODES)
        if args.util_linux_exclusive_options:
            passes.append(EXCLUSIVE_OPTIONS)
        if args.util_linux_ascii_case:
            passes.append(ASCII_CASE)
        if args.dead_pointer_blocks:
            passes.append(DEAD_BLOCKS)
        if args.coreutils_option_bounds:
            passes.append(OPTION_BOUNDS)
        if args.gnulib_getopt_exchange:
            passes.append(GETOPT_EXCHANGE)
        if args.inetutils_help_columns:
            passes.append(ARGP_COLUMNS)
        if args.inetutils_argp_input:
            passes.append(ARGP_INPUT)
        if args.glibc_ctype_values:
            passes.append(CTYPE_VALUES)
        if args.post_unused_c_types:
            passes.append(UNUSED_LAYOUTS)
        if not passes:
            parser.error("select declaration rankings, checked C strings or shared stdio layouts")
        print(json.dumps(build(args.link, args.archive, parent, passes, args.output, reuse=args.reuse),
                         sort_keys=True))
    else:
        parser.error("supply the compiler control, archive and three rankings")
