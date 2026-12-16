"""Line classification, edit scripts, unified diffs and patch application."""
from graph_group import certify
from values import declarations


def validate(arch, files, out):
    tables = declarations(out/(arch+".types"))
    table, = [v for k,v in tables.items() if k.startswith("diffy-")]
    for key, fields in (("HunkRange","start len"), ("Hunk","old_range new_range function_context lines"),
                        ("Patch","original modified hunks"), ("Span","s pos len"), ("V","off v"),
                        ("Classifier","slots entries"),
                        ("DiffOptions","context_len original_filename modified_filename")):
        if table[key] != [["named "+fields]]:
            raise ValueError(("unexpected diff declaration", key))
    for key, head in (("Line",["Context","0","tuple 0"]), ("DiffOp",["Equal","0","tuple 0 1"])):
        if table[key] != [head,["Delete","1","tuple 0"],["Insert","2","tuple 0"]]:
            raise ValueError(("unexpected diff tag", key))
    grep, = [v for k,v in tables.items() if k.startswith("rustbox_grep-")]
    opts = "syntax ignore_case invert whole word only quiet count list_if_matched number byte_offset text filenames limit"
    if (grep["Pattern"] != [["Fixed","0","tuple 0"],["Re","1","tuple 0"]]
            or grep["Options"] != [["named "+opts]] or grep["OutBuf"] != [["named buf"]]):
        raise ValueError("unexpected grep declaration")
    names = ("escape quotePath rangeText decode parseRange hunkHeader parseOne hunkLine snake conquer "
             "shiftUp shiftDown compact capacity hashWords grow classify original modified patch "
             "filename hunks failure applyBytes candidate load spanText diff compare difference ignored filtered "
             "tree isLink fill cmp patchArgs patchName patchTree paths texts readOne sdiff column pad "
             "formatRow diff3 changes mapping compile find boundary records put printLine search "
             "matchLine execute message oneFile").split()
    return certify(arch, out, files, "diffs", "Diffs", "DiffConstants", ("diffy","rustbox_grep"), 44, names)
