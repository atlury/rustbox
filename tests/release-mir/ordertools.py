"""Hash table probes, key order, stable merge, joins and adjacent groups."""
from graph_group import certify, check_layouts


def validate(arch, files, out):
    crates = ("rustbox_primitive_core", "rustbox_primitives")
    files = [p for p in files if p.name.startswith("rustbox_primitive_core-") or
             p.name.startswith("rustbox_primitives-") and "fn sort::run(" in p.read_text()]
    check_layouts(arch, out, crates, {
        "fxhash::FxHasher": "named hash",
        "fxhash::FxMap": "named slots entries tombstones",
        "fxhash::FxSet": "tuple 0",
        "sort_key::Order": "named keys global sep stable unique",
        "sort_key::KeyOpts": "named ignore_blanks_start ignore_blanks_end numeric version reverse fold dictionary printable",
        "sort_key::KeyField": "named sword schar eword echar opts",
        "join::Separator": "Blanks Whole Byte1",
        "join::Row": "named data fields",
        "join::Column": "Key Field2",
        "join::Layout": "named keys sep delim auto columns empty ignore_case",
        "join::Source": "named input side current warned",
        "sort::Cursor": "named scratch side range",
        "sort::Target": "File1 Scratch3",
        "sort::Output": "named target buf delim",
        "sort::LineArena": "named data items",
        "tsort::Item": "named name count printed successors",
        "uniq::Key": "named fields skip width",
    })
    scope = set("batch budget comm field file_prefixlen filevercmp find_field_bounds fxhash join merge_k "
                "numeric sort sort_key tsort uniq verrevcmp".split())
    names = ("hashBytes capacity rehash get getMut insert getInsert remove mapFrom setFrom flag transform "
             "keyCompare transformCall numeric position field keyPart fieldBounds suffix version versionByte "
             "fileVersion order prefixKey compareRows comm row joinOutput joinField advance join rightRun leftRun "
             "readRun batch batchUnique merge winner mergeUnique budget runSort sort useScratch scratchRef topo "
             "uniqKey runUniq groupUniq emitUniq").split()
    return certify(arch, out, files, "ordertools", "OrderTools", "OrderConstants", crates, 58, names, scope=scope)
