"""Integer and decimal calculator contracts."""
from graph_group import certify
from values import declarations


def validate(arch, files, out):
    table, = [v for k,v in declarations(out/(arch+".types")).items() if k.startswith("rustbox_bc-")]
    for key, fields in (
        ("decimal::BigDec","neg mag scale"), ("dc::Machine","data regs ibase obase scale steps"),
        ("parser::BcInterner","map next_id"), ("parser::BcParser","toks interner pos depth max_depth"),
        ("parser::BcFunc","params autos body"), ("input::Lines","reader buf start end"),
        ("BcVm","input interner vars arrays funcs scale ibase obase last out out_col call_depth eval_depth steps")):
        if table[key] != [["named "+fields]]:
            raise ValueError(("unexpected calculator layout", key))
    for key, variants in (
        ("dc::Item","N1 S1"), ("Flow","None Break Continue Return1"), ("BcStop","Halt Arity Runtime1"),
        ("EvalArg","Val1 Array1"), ("parser::BcParam","Scalar1 ArrayVal1 ArrayRef1"),
        ("parser::BcCallArg","Expr1 Array1"), ("parser::BcAuto","Scalar1 Array1"), ("parser::BcPrintArg","Expr1 Str1"),
        ("parser::BcExpr","Num2 Var1 Arr2 Assign4 IncDec UnaryMinus1 Not1 Chain2 Call2 Paren1"),
        ("parser::BcStmt","Expr1 Print1 Str1 Block1 If3 While2 For4 Return1 Define2 Break Continue Halt"),
        ("parser::BcTok","Num1 Ident1 Str1 Newline Semi Comma LParen RParen LBrace RBrace LBrack RBrack "
                         "Assign OpAssign1 PlusPlus MinusMinus Plus Minus Star Slash Percent Caret Rel1 AndAnd OrOr Bang Kw1")):
        tags = []
        for i, tag in enumerate(variants.split()):
            shape = "named name idx inc post" if tag == "IncDec" else "unit"
            if tag[-1].isdigit():
                shape = "tuple "+" ".join(map(str,range(int(tag[-1]))))
                tag = tag[:-1]
            tags.append([tag,str(i),shape])
        if table[key] != tags:
            raise ValueError(("unexpected calculator tag", key))
    names = ("truncate ordering align divide power radix formatNum printItem number execute registerKey dc intern "
             "lex lineNo stmtEnd top func stmt statement expr parseOr parseAnd parseNot assign add mul pow unary "
             "primary parse readExpr emitNum array getArray lookup setArray getVar setVar binary eval inner call "
             "localVar execStmt unescape line unit program dispatch run message").split()
    return certify(arch, out, files, "calculator", "Calculator", "CalcConstants", ("rustbox_bc",), 10, names)
