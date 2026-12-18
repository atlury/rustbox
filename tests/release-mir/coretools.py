"""Numeric and byte operations shared by the primitive utilities."""
import re
from abi import graph
from graph_group import certify, check_layouts
from values import bodies


def early_prime(body):
    # Extract the trial divisors and the threshold below which no witness
    # test runs. Compare the entire interval with an independent sieve.
    values, = re.findall(r"= \[(const [^\]]+_u64)\];", body)
    primes = [int(p) for p in re.findall(r"const (\d+)_u64", values)]
    small, stop, *_ = map(int, re.findall(r"Lt\(copy _1, const (\d+)_u64\)", body))
    if small != 2 or stop != 41**2:
        raise ValueError("unexpected prime interval")
    composite = {i*j for i in range(2, 41) for j in range(i, (stop-1)//i+1)}
    for n in range(small, stop):
        if next((p == n for p in primes if n % p == 0), True) != (n not in composite):
            raise ValueError(("trial division", n))


def validate(arch, files, out):
    crates = ("rustbox_primitive_core",)
    path, = [p for p in files if p.name.startswith("rustbox_primitive_core-")]
    prime, = [graph(body) for _, sig, body in bodies(path.read_text()) if sig.startswith("fn is_prime_u64(")]
    early_prime(prime)
    check_layouts(arch, out, crates, {
        "diag::Author": "named ascii utf8",
        "expr_eval::BigInt": "named neg mag",
        "extfloat80::ExtFloat80": "tuple 0",
        "extfloat80::ParsedFloat": "named value consumed range_error",
        "extfloat80::FloatFormatSpec": "named conv upper left_justify plus space alt_form zero_pad width prec dec_pt",
        "factor::BigUint": "named limbs",
        "factor::Mont64": "named n n_inv r2 one",
        "factor::MontBig": "named m n0i one r2",
        "getopt::OptSpec": "named long short arg_kind val",
        "getopt::ParsedArgs": "named events operands",
        "getopt::OptError": "named stderr",
        "mcel::Mcel": "named ch len width is_sep",
        "wc_core::WcCounts": "named lines words chars bytes max_line_length",
        "wc_core::WcStream": "named counts linepos in_word carry carry_len",
        "signal::SigEntry": "named num name desc",
    })
    names = ("authors version errno echoFlag echo fromBytes add size parseInt compare half sign significand "
             "unsigned extended single zero parseExtended parseSingle exponent hexFloat formatExtended common "
             "shortestSingle shortestDouble prime pollard factors largePrime divisor factor specialBracket "
             "atom bracket glob errorChar getopt asciiContains nonempty locale utf8 scan classify quote sleep "
             "sumDuration width tail process feed finish count repeated argmatch choices loadavg signalName "
             "signalMessage signalNumber rtOffset signalOperand").split()
    scope = ("append_char_for_error detect_locale extfloat80 format_extfloat format_hex_float "
             "format_version_authors is_prime_u64 operand2sig parse_f80 parse_getopt_long quote_with_options "
             "render_echo sig2str strsignal unicode_char_width wc_core").split()
    return certify(arch, out, files, "coretools", "CoreTools", "CoreToolsConstants", crates, 38, names, scope=scope)
