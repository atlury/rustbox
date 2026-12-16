"""AWK syntax, formatting and interpreter layout contracts."""
from graph_group import certify, check_layouts


def validate(arch, files, out):
    crates = ("rustbox_awk", "rustbox_awk_syntax")
    expected = {
        "generated::Generated": "named outputs data open bytes",
        "io::Files": "named named root",
        "io::Source": "File1 Memory1",
        "io::Lines": "named reader buf start end",
        "machine::Special": ("Nr Nf Fnr Fs Rt Rs Ofs Ors Filename Subsep Rstart Rlength Convfmt Ofmt Ignorecase Argind Argc "
                "Length"),
        "machine::VarRef": "Spec1 Slot1",
        "machine::MathOp": "Add Sub Mul Div Mod Pow",
        "machine::CmpOp": "Lt Le Gt Ge Eq Ne",
        "machine::VExpr": ("Num1 Str1 Regex1 Var1 Field1 Sublist1 Index2 BadIndex Assign3 Inc:target,delta,pre Neg1 Not1 "
                "Math3 Concat2 Cmp3 Match:neg,text,pat Logic:is_or,lhs,rhs Ternary3 InArray2 CallUser2 "
                "CallBuiltin2"),
        "machine::VRedir": "Trunc1 Append1 Pipe1",
        "machine::VStmt": ("Empty Block1 Expr1 If3 While2 DoWhile2 For4 ForIn3 Break Continue Next Nextfile Exit1 Return1 "
                "Delete2 Print2 Printf2"),
        "machine::VPat": "Begin End Always Expr1 Range2",
        "machine::VRule": "named pat act",
        "machine::VFunc": "named params body",
        "machine::Compiler": "named sym_map sym_names fn_map",
        "machine::Flow": "Normal Break Continue Next Exit1 Return1",
        "machine::ArgumentKind": "Scalar Array1",
        "machine::Slot": "named scalar cell",
        "machine::ResolvedTarget": "Var1 Field1 Index2",
        "machine::Interp": ("named sym_map sym_names slots argv_slot fields funcs rules rng_active stdout_buf nr fnr nf fs "
                "rs rt ofs ors filename subsep convfmt ofmt ignorecase ignorecase_val argind argc exit_code "
                "unwind next_arg had_input files input generated sort_pipe input_pipe seed random getline_files "
                "matcher depth nextfile match_start match_len"),
        "matcher::Matcher": "named cache occ",
        "sort::Pipe": "named order data lines",
        "value::Scalar": "named s n num_ready strnum uninit numval",
        "value::Value": "Scalar1 Array1",
        "ast::Program": "Rules1",
        "ast::Rule": "named pattern action",
        "ast::Pattern": "Begin End Expr1 Range2",
        "ast::Stmt": ("Block1 Expr1 If3 While2 DoWhile2 For4 ForIn3 Break Continue Next Nextfile Exit1 Return1 Delete2 "
                "Print2 Printf2 Empty"),
        "ast::Redir": "Trunc1 Append1 Pipe1",
        "ast::Expr": ("Num1 Str1 Regex1 Var1 Field1 Index2 Sublist1 Assign2 PlusAssign2 MinusAssign2 MulAssign2 "
                "DivAssign2 ModAssign2 PowAssign2 PostInc1 PostDec1 PreInc1 PreDec1 Neg1 Not1 Add2 Sub2 Mul2 "
                "Div2 Mod2 Pow2 Concat2 Lt2 Le2 Gt2 Ge2 Eq2 Ne2 Match2 NoMatch2 And2 Or2 Ternary3 Call2 InArray2"),
        "ast::FuncDef": "named name params body",
        "lexer::Tok": ("Num1 Str1 Ident1 Eof Begin End If Else While Do For In Break Continue Next Exit Function Return "
                "Delete Getline Print Printf Nextfile LBrace RBrace LParen RParen LBracket RBracket Comma "
                "Semicolon Colon Question Newline Assign PlusAssign MinusAssign MulAssign DivAssign ModAssign "
                "PowAssign Plus Minus Star Slash Percent Caret StarStar Eq Ne Lt Le Gt Ge Match NoMatch AndAnd "
                "OrOr Not Inc Dec Dollar Pipe"),
        "lexer::Lexer": "named src pos line",
        "parser::Parser": "named depth expr_remaining lx cur line no_gt peeked",
    }
    check_layouts(arch, out, crates, expected)
    names = ("intText infinity coerce printf unsigned conversion exponential mantissa significant hexadecimal "
             "precision pad strtonum digit validFormat builtin newProgram append finish operation fill newlines "
             "record builtinName arithmetic comparison compile compileExpr redir compileStmt machine "
             "compileRule arguments environment phases phase mainRecord runEdge setRecord rebuild setField "
             "rules truth execStmt emit eval regex array ensureArray emptyArray getVar defaultValue target "
             "assign assignField assignIndex assignVar ignoreCase callUser callBuiltin invoke existsKey argKind "
             "getline sortValues sortCompare operand identifier power fieldIndex matchAll span split replace "
             "newSort appendSort flush empty fromStr fromInput number parseNum strict toString cmpScalar "
             "unescape execute sources skip nextToken lexString lexNumber regexBody keyword nested bump eat "
             "skipLines ident function rule block statement body forStmt printStmt expr parseAssign parseOr "
             "lvalue parseAnd parseMatch parseCmp parseArith increment parseOperand primary defaultPrint "
             "parseFull").split()
    return certify(arch, out, files, "awktools", "AwkTools", "AwkConstants", crates, 92, names)
