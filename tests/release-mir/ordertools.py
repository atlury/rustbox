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
    return certify(arch, out, files, "ordertools", "OrderTools", "OrderConstants", crates, 57, names, scope=scope)


def slots(arch,files,out):
    """Read the slot sentinels independently at every probe and deletion."""
    import re
    from launch_path import group, verify
    probes = {'rehash':(15,), 'get':(7,9), 'getMut':(7,9),
              'insert':(5,14), 'getInsert':(5,16), 'remove':(7,9,16)}
    code,_ = group(files,None,'OrderTools',len(probes),__name__,probes.__contains__)
    def markers(c):
        empty,dead = [],[]
        for name,pcs in probes.items():
            for i,pc in enumerate(pcs):
                pat = r'const (\d+)_usize' if i==2 else r'\[(\d+): bb'
                value, = re.findall(pat,c[name][pc][0 if i==2 else -1])
                (dead if i else empty).append(value)
        return dict(empty=','.join(empty),dead=','.join(dead))
    changes = []
    for name,pcs in probes.items():
        for i,pc in enumerate(pcs):
            old = 2**32-1-int(i!=0)
            changes.append((name,(pc,0) if i==2 else pc,str(2**64-1-int(i!=0)),str(old),f'live {old} = true'))
    verify(arch,out,'SlotIndex',code,{},markers,'agreement',changes)
