"""jq filtering, stream operations and JSON value contracts."""
from graph_group import certify, check_layouts


def validate(arch, files, out):
    crates = ("rustbox_jq",)
    expected = {
        "filter::Tok": ("Dot DotDot DotField1 Quest Pipe Comma Semi Colon LParen RParen LBrack RBrack LBrace RBrace "
                "Assign Update AddEq SubEq MulEq DivEq RemEq AltEq Alt Eq Ne Le Ge Lt Gt Add Sub Mul Div Rem "
                "Num1 Ident1 Var1 Str1"),
        "filter::RawStrPart": "Lit1 Code1",
        "filter::MathOp": "Add Sub Mul Div Rem",
        "filter::CmpOp": "Eq Ne Lt Le Gt Ge",
        "filter::BinOp": "Pipe1 Comma Assign Update UpdateMath1 UpdateAlt Alt Or And Cmp1 Math1",
        "filter::Pat": "Var1 Arr1 Obj1",
        "filter::StrPart": "Lit1 Expr1",
        "filter::PathPart": "Index1 Values Range2",
        "filter::PathStep": "named part optional",
        "filter::Def": "named name args body",
        "filter::DefArg": "Var1 Filter1",
        "filter::Expr": ("Id Recurse Empty Num1 Str1 Arr1 Obj1 Neg1 Bin3 If2 Try2 Reduce4 Foreach5 Label2 Break1 Defs2 "
                "Var1 Call2 Path2"),
        "filter::P": "named toks pos depth",
        "filter::Program": "named base_env root",
        "filter::Closure": "named args body env self_key",
        "filter::BaseEnv": "named vars",
        "filter::Binding": "Var2 Fn3 Label2",
        "filter::Env": "named base parent bind next_label",
        "filter::Exn": "Err1 Break1",
        "value::RcStr": "tuple 0",
        "value::ObjMap": "named entries index",
        "value::V": "Null Bool1 Num1 Wide1 Str1 Array1 Object1",
        "value::JsonLexer": "named s",
    }
    check_layouts(arch, out, crates, expected)
    names = ("lexString tokenize litString pushStep eatKey isKey strParts defs program pattern binop atom entry "
             "postfixPath reserved climbAs step rewrite precedence builtin variables checkExpr withVar withFn "
             "withLabel getVar getFn getLabel compile bindDefs bindPat evalMath recurse sink label negate "
             "reduce foreach bindInput alt logic firstUpdate ifSink bindCall closure builtinSink has "
             "containsKey trim first last limit skip pathsRecurse pathsOf updateRecurse updateSteps updateOpt "
             "applyPath contains flatten floor ceil round hashKey rebuild position put integer number wide "
             "exact fmtString spaces parseStr parseNum parseDepth length sorted intValue asString pairs "
             "enumerate values index slice updateValues updateIndex updateSlice render indent rangeObj cmp "
             "equal add sub neg mul div rem run output").split()
    return certify(arch, out, files, "jqtools", "JqTools", "JqConstants", crates, 20, names)
