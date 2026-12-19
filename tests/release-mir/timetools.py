"""Civil time, time zone and date formatting contracts."""
from graph_group import certify, check_layouts


def validate(arch, files, out):
    crates = ("rustbox_primitive_core", "rustbox_primitives")
    files = [p for p in files if p.name.startswith("rustbox_primitive_core-") or
             p.name.startswith("rustbox_primitives-") and "fn date::run(" in p.read_text()]
    check_layouts(arch, out, crates, {
        "tz_datetime::TzType": "named gmtoff isdst abbr",
        "tz_datetime::PosixRule": "MonthWeekDay:m,w,d,time_sec JulianOneBased:j,time_sec JulianZeroBased:n,time_sec",
        "tz_datetime::PosixTz": "named std_abbr std_offset dst",
        "tz_datetime::PosixDst": "named dst_abbr dst_offset start end",
        "tz_datetime::TzKind": "Utc Fixed:offset,abbr Posix1 Tzif:transitions,type_idxs,types,footer",
        "tz_datetime::TzRule": "named raw_spec kind",
        "tz_datetime::ParsedDateTime": "named sec nsec is_now debug_lines",
        "tz_datetime::RelUnit": "Year Month Week Day Hour Minute Second",
        "tz_datetime::RelAdjust": "named years months days hours minutes seconds ns",
        "tz_datetime::ZoneToken": "Offset1 LocalDst1",
        "ports::date::DateLocaleCal": "Gregorian Thai Ethiopian Iranian En12Hour",
        "ports::date::LocaleTimeData": "named am pm d_t_fmt d_fmt t_fmt t_fmt_ampm date_fmt",
        "ports::date::DateSink": "Vec1 Stdout:sys,program_name,buf",
    })
    scope = ("EXTRA_UTC_SPECS ISO_FORMATS MONTH_FULL RFC3339_FORMATS THAI_MONTH_FULL WEEKDAY_ABBR "
             "WEEKDAY_FULL adjust_resolution_format apply_num_rel_unit civil_to_epoch clock_realtime_res_ns "
             "date extract_leading_tz format_date_to_sink_depth format_utc_offset_tag format_zone_offset "
             "load_locale_time_data load_tz_rule military_zone_offset normalize_locale_name pad_ascii_text "
             "pad_num parse_datetime parse_dst_rule parse_epoch_seconds parse_frac_ns parse_hms_offset "
             "parse_i64_digits parse_posix_abbr parse_posix_tz parse_posixtime parse_signed_zone_offset "
             "parse_tzif_block parse_tzif_bytes push_final_debug push_invalid_datetime_debug push_rel_debug "
             "push_time_and_trailing_zone res_width resolve_year rule_day last_transition skip_tzif_v1_block "
             "split_tokens strip_paren_comments take_digits tz_datetime zone_from_word").split()
    names = ("civilClock pairs pivot abbreviation digits hms rule slash posix transition priorDay tzifBlock v1Skip "
             "tzif ruleSelect resolve localUtc load military zone prefixZone comments decimal fraction epoch "
             "offset zoneTag tokens trailing debugRel debugBad debugFinal dateTime datePredicate relative "
             "localeName localeLoad localeIndex localeData localeText localeTable localeField flush push "
             "extend repeatByte padNumber padText zoneFmt resolution width adjust dateFmt runDate").split()
    return certify(arch, out, files, "timetools", "TimeTools", "TimeConstants", crates, 74, names, ("runDate",), scope)
