"""LALR construction, Bison and Flex generation."""
from graph_group import certify
from values import declarations


def validate(arch, files, out):
    types = declarations(out/(arch+".types"))
    crates = ("lilytub_lalr", "rustbox_bison", "rustbox_flex")
    layouts = (
        {"FxMap":"slots entries", "Rule":"lhs rhs prec", "State":"actions default_reduction gotos",
         "Grammar":"terminals display nonterminals rules prec", "Tables":"states conflicts",
         "FlatBitMatrix":"data words", "Builder":"g rule_start item_rule rules_of nullable words",
         "Lr0State":"kernel transitions", "Ctx":"vals edges n stack"},
        {"Spec":"prologue after_union pure parse_params lex_params expect union locations types names precedence start destruct rules",
         "Rule":"lhs rhs prefix action precedence"},
        {"Spec":"defs modes rules prologue local tail nodefault noyywrap noinput nounput lines",
         "pattern::Parser":"s defs depth nodes", "Rule":"active bol re back action"})
    for crate, layout in zip(crates, layouts):
        table, = [v for k,v in types.items() if k.startswith(crate+"-")]
        for key, fields in layout.items():
            if table[key] != [["named "+fields]]:
                raise ValueError(("unexpected generator declaration", crate, key))
        if crate == crates[0] and (table["FxH"] != [["tuple 0"]]
                or table["Sym"] != [["T","0","tuple 0"],["N","1","tuple 0"]]
                or table["Action"] != [["Shift","0","tuple 0"],["Reduce","1","tuple 0"],["Error","2","unit"]]
                or table["Assoc"] != [[a,str(i),"unit"] for i,a in enumerate(("Left","Right","NonAssoc","Precedence"))]):
            raise ValueError("unexpected LALR tag or hash layout")
    names = ("hashBytes hash rehash getSlot insertSlot grammar terminal setBit rowBit merge states "
             "nullable emptyRule closure automaton digraph traverse tables resolve describe "
             "token decl readGrammar action charCode symbol nonterminal parser index ints bison "
             "escape charClass repeatCount group width pattern patternEnd actionEnd readScanner "
             "rule scanner array flex").split()
    return certify(arch, out, files, "generators", "Generators", "GeneratorConstants", crates, 33, names)
