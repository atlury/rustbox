"""Check little-endian multiword integer operations in the factor engine."""
from pathlib import Path
from abi import capture, graph
from values import bodies, check_lean, declarations

base = Path(__file__).with_name("Limbs.mir.in")
rules = dict(s.split("\n", 1) for s in base.read_text().strip().split("\n\n"))
proofs = {"one": "one", "from_u64": "fromWord", "from_u128": "fromWide",
          "trim": "trimSpec", "mul_add_u64": "mulAddSpec", "div_rem_u64": "divRem", "pow10": "pow10",
          "pow": "montWord", "pow_mont": "montWide", "gcd_big": "gcdSpec",
          "gcd_u64": "binaryGcd", "mul_schoolbook": "schoolbook", "from_decimal": "parseDigits",
          "to_be_bytes_trimmed": "bigEndian", "add_slices": "sumSpec", "sub_slices": "diffSpec",
          "sub_in_place": "diffSpec", "add_at_offset": "offsetSpec", "cmp_slices": "cmpSpec",
          "mul_slices": "karatsuba", "shl_bits": "shiftL", "shr_bits": "shiftR",
          "mont_sub_cond": "reduction", "mont_add": "modularAdd", "limbs_abs_diff": "absolute",
          "mont_r_and_r2": "radices", "mont_mul": "montProduct", "mont_from": "convert",
          "div_rem": "division"}


def validate(arch, files, out):
    hits = {}
    tables = declarations(out/(arch+".types"))
    for path in files:
        if not path.name.startswith("rustbox_primitive_core-"):
            continue
        if any(tables[path.stem]["factor::"+name] != [["named "+fields]]
               for name, fields in (("BigUint", "limbs"), ("Mont64", "n n_inv r2 one"), ("MontBig", "m n0i one r2"))):
            raise ValueError("factor limbs")
        text = path.read_text()
        zero = "&u64", "let mut _0: &u64; let mut _1: u64; bb0: { _1 = const 0_u64; _0 = &_1; return; }"
        empty = "&[u64; 0]", "let mut _0: &[u64; 0]; let mut _1: [u64; 0]; bb0: { _1 = []; _0 = &_1; return; }"
        some = ("&Option<&u64>", "let mut _0: &core::option::Option<&u64>; let mut _1: core::option::Option<&u64>; "
                "let mut _2: &u64; let mut _3: &u64; let mut _4: u64; bb0: { _4 = const 0_u64; _3 = &_4; "
                "_2 = &(*_3); _1 = Option::<&u64>::Some(move _2); _0 = &_1; return; }")
        for name, constants in (("add_slices", [zero, zero]), ("sub_slices", [zero]), ("sub_in_place", [zero]),
                                ("mul_slices", [empty, some, some])):
            for i, (ty, init) in enumerate(constants):
                label = f"const {name}::promoted[{i}]: {ty} = {{"
                if text.count(label) != 1 or " ".join(text.split(label)[1].partition("\n}")[0].split()) != init:
                    raise ValueError(label)
        for pos, sig, body in bodies(text):
            if sig not in rules:
                continue
            if capture(rules[sig], graph(body)) is None:
                raise ValueError(sig)
            name = sig[3:].partition("(")[0].split("::")[-1]
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "limbs", proofs[name]
    if {sig for _, _, sig in hits} != set(rules) or len(hits) != len(proofs):
        raise ValueError(hits)
    dest = out/(arch+"-factor.lean")
    with dest.open("x") as proof:
        proof.write(base.with_name("Limbs.lean.in").read_text())
    check_lean(dest, ["one", "fromWord", "fromWide", "trimSpec", "trimmed", "carry", "productSpec",
                      "mulAddSpec", "divideStep", "divideSpec", "divRem", "powerSpec", "pow10",
                      "rightSpec", "montWord", "leftSpec", "montWide", "gcdSpec",
                      "stripped", "boundedShift", "dropEven", "common", "steinSpec", "binaryGcd", "gcdFits", "rowBound",
                      "rowSpec", "window", "schoolSpec", "schoolbook", "indices", "packaged", "chunkSpec", "parseDigits",
                      "appendBE", "readBack", "bigEndian", "zeroBytes",
                      "lowWord", "sumSpec", "diffSpec", "valueAppend", "neutral", "bumpSpec", "placeSpec", "padded",
                      "offsetSpec", "shorter", "equalWidth", "cmpSpec", "blockSpec", "cross",
                      "splitSpec", "balanced", "orderedSpec", "karatsuba",
                      "radixSplit", "shuttle", "lspec", "rspec", "splitPower", "shiftL", "dropWords", "shiftR",
                      "pairSpec", "walkSpec", "mask", "reduction", "modularAdd", "complement", "absolute", "doubleWord",
                      "doubleSpec", "radices", "invert", "cancelSpec", "stepBound", "ciosSpec", "montProduct",
                      "convert", "extendedRow", "highWords",
                      "smallerTop", "correction", "estimate", "repaired", "windowSpec", "appendDigit",
                      "fitWindow", "recurrence", "normalizedDiv", "borrowDigit", "subtractSpec", "lastBorrow",
                      "addBack", "unscale", "shortDivision", "division"])
    print(arch, len(hits), "multiword integer operations")
    return hits
