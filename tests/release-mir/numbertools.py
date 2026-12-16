"""Radix conversions, tab stops, numeric formatting and pathname projections."""
from graph_group import certify, check_layouts


def validate(arch, files, out):
    crates = ("rustbox_primitive_core",)
    files = [p for p in files if p.name.startswith("rustbox_primitive_core-") and "fn encode_base32(" in p.read_text()]
    check_layouts(arch, out, crates, {
        "base_encoding::Base32Decoder": "named block len",
        "base_encoding::Base64Decoder": "named buf len",
        "base58::Base58": "named decode limbs leading_zeroes total_accepted",
        "expand_tabs::TabStops": "named tab_size extend_size increment_size max_column_width tab_list",
        "expand_tabs::TabParseError": ("SlashOnlyLast PlusOnlyLast SlashNotAtStart1 PlusNotAtStart1 TooLarge1 "
                                      "InvalidChars1 ZeroTabSize NotAscending MutuallyExclusive TooFarApart"),
        "size::SizeError": "Invalid Overflow",
        "size::TruncateRelMode": "Abs Rel Min Max RoundDown RoundUp",
        "size::TruncateParseError": "MultipleRelativeModifiers InvalidNumber Overflow DivisionByZero",
        "numfmt_scale::NumericLocale": "named kind decimal_point thousands_sep grouping",
        "numfmt_scale::ParsedFormat": "named prefix suffix grouping zero_pad pad precision",
        "numfmt_scale::ParsedValue": "named negative int_mag frac_mag frac_digits output_prec scale_mult",
        "numfmt_scale::NumfmtConfig": ("named from_scale from_unit to_scale to_unit round suffix unit_sep "
                                      "grouping padding format invalid locale"),
        "numfmt_scale::RoundMethod": "Up Down FromZero TowardsZero Nearest",
        "numfmt_scale::ScaleKind": "None Auto Si Iec IecI",
    })
    names = ("unescape hexPair encode64 exact64 encode32 group32 feed32 emit32 wrapLines chunk64 feed64 "
             "finish64 tabWidth stops finalizeStops nextStop groupDecimal autoSize unsignedSize digitValue truncateSize "
             "fileLength containsCI locale numFormat unit blank skipBlank integral human roundDiv groupDigits "
             "scaled formatOne zeroPad pad baseName withSuffix dirName update58 finish58").split()
    scope = ("base_encoding autoscaled_size parse_truncate_size truncate_length numfmt_scale parse_numfmt_format "
             "parse_unit_size is_blank_or_nbsp parse_human_number format_one_number basename_with_suffix").split()
    return certify(arch, out, files, "numbertools", "NumberTools", "NumberConstants", crates, 22, names, scope=scope)
