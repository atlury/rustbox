"""Check a Rustbox .lex.c and a flex -8 -Cf reference generated from the same .l."""
import argparse
import ast
import json
from pathlib import Path
import re
import subprocess
import tempfile


def table(source, name):
    declaration = rf"^static const [\w ]+ {name}(?:\[\d*\])+\s*=\s*([\s\d,{{}}-]+);"
    bodies = re.findall(declaration, source, re.MULTILINE)
    if len(bodies) != 1:
        raise ValueError(f"expected one numeric C initializer for {name}")
    return ast.literal_eval(bodies[0].replace("{", "[").replace("}", "]"))


def machine(transitions, labels, starts):
    states = len(labels)
    if len(transitions) != states or any(not 0 <= dest < states for row in transitions for dest in row):
        raise ValueError("invalid scanner transition target")
    if not all(0 <= state < states for state in starts):
        raise ValueError("invalid initial state")
    return dict(transitions=transitions, labels=labels, starts=starts)


def modes(source):
    block = re.search(r"^#define INITIAL 0\n(?:#define [A-Za-z_]\w* [0-9]+\n)*", source, re.MULTILINE)
    if block is None:
        raise ValueError("missing scanner start conditions")
    return block[0].splitlines()


def kernel_machines(candidate, reference):
    classes = table(candidate, "yyclass")
    if len(classes) != 256 or min(classes) < 0:
        raise ValueError("expected the full byte alphabet")
    # Rustbox encodes a successful transition as state index plus one.
    left = [[0] * 256]
    for row in table(candidate, "yystep"):
        if any(target < 0 for target in row):
            raise ValueError("invalid Rustbox transition")
        left.append([row[c] for c in classes])
    eof_rules = set(table(candidate, "yyeofrule")) - {0}
    num_rules = int(re.search(r"^#define YY_NUM_RULES (\d+)$", reference, re.MULTILINE)[1])
    rule_limit = len(table(candidate, "yyback"))
    if any(not 0 < rule < rule_limit for rule in eof_rules):
        raise ValueError("invalid EOF rule")
    if rule_limit - len(eof_rules) != num_rules:
        raise ValueError("inconsistent rule numbering")
    # Flex numbers EOF actions separately and adds an implicit default rule.
    raw = table(candidate, "yyaccept")
    if any(not 0 <= rule < rule_limit or rule in eof_rules for rule in raw):
        raise ValueError("invalid accepting byte rule")
    labels = [0] + [rule - sum(1 for eof in eof_rules if eof < rule)
                    for rule in raw]
    starts = table(candidate, "yystart")
    conditions = modes(reference)
    if modes(candidate) != conditions or len(starts) != 2 * len(conditions):
        raise ValueError("different scanner start conditions")
    if len(labels) != len(left) or not all(0 <= s < len(left)-1 for s in starts):
        raise ValueError("invalid Rustbox state indices")
    lhs = machine(left, labels, [s + 1 for s in starts])

    indexed = "yy_ec[256]" in reference
    classes = table(reference, "yy_ec") if indexed else list(range(256))
    nul = table(reference, "yy_NUL_trans") if " yy_NUL_trans[" in reference else None
    if nul is None and "yy_nxt[yy_current_state][1]" not in reference:
        raise ValueError("unrecognized Flex NUL transition encoding")
    right = []
    for state, row in enumerate(table(reference, "yy_nxt")):
        decoded = [max(0, row[c]) for c in classes]
        decoded[0] = max(0, nul[state] if nul is not None else row[1])
        right.append(decoded)
    right[0] = [0] * 256
    labels = [a if 0 < a < num_rules else 0 for a in table(reference, "yy_accept")]
    bol = "yy_current_state += YY_AT_BOL();" in reference
    rhs = machine(right, labels, [1 + 2 * (i // 2) + (i % 2 if bol else 0)
                                        for i in range(len(starts))])
    return lhs, rhs


def certificate(left, right):
    numbers = {}
    pairs = []
    rows = []

    def index(pair):
        if pair not in numbers:
            numbers[pair] = len(pairs)
            pairs.append(pair)
        return numbers[pair]

    roots = [index(pair) for pair in zip(left["starts"], right["starts"])]
    for a, b in pairs:
        edges = zip(left["transitions"][a], right["transitions"][b])
        rows.append(dict(left=a, right=b, next=[index(pair) for pair in edges]))
    return dict(left=left, right=right, rows=rows, roots=roots)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("reference", type=Path)
    args = parser.parse_args()
    machines = kernel_machines(args.candidate.read_text(), args.reference.read_text())
    proof = Path(__file__).resolve().parents[1] / "proofs/ScannerEquivalence.lean"
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "tables.json"
        path.write_text(json.dumps(certificate(*machines), separators=(",", ":")))
        subprocess.run(["lean", "--run", str(proof), str(path)], check=True)


if __name__ == "__main__":
    main()
