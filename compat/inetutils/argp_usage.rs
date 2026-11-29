// SPDX-License-Identifier: LGPL-3.0-or-later
// GNU Inetutils lib/argp-help.c. The option and entry arrays belong to the
// sorted help list and stay alive throughout sorting and usage formatting.
unsafe fn argp_entry_options(entry: &hol_entry) -> &[argp_option] {
    if entry.num == 0 {
        &[]
    } else {
        unsafe { ::core::slice::from_raw_parts(entry.opt, entry.num as usize) }
    }
}

// An alias inherits the last eligible real option, including a hidden one.
// The first table element is the initial real option even when it is shadowed.
fn visit_argp_options(
    options: &[argp_option],
    mut eligible: impl FnMut(&argp_option) -> bool,
    mut visit: impl FnMut(&argp_option, &argp_option) -> i32,
) -> i32 {
    let mut real = match options.first() {
        Some(option) => option,
        None => return 0,
    };
    for option in options {
        if eligible(option) {
            if option.flags & OPTION_ALIAS == 0 {
                real = option;
            }
            if option.flags & OPTION_HIDDEN == 0 {
                let result = visit(option, real);
                if result != 0 {
                    return result;
                }
            }
        }
    }
    0
}

unsafe fn visit_argp_short(
    entry: &hol_entry,
    visit: impl FnMut(&argp_option, &argp_option) -> i32,
) -> i32 {
    let options = unsafe { argp_entry_options(entry) };
    if options.is_empty() {
        return 0;
    }
    // make_hol and hol_append store each key once in a terminated string.
    // Each entry points at a suffix of that string (at most 255 key bytes).
    let mut keys = unsafe { ::std::ffi::CStr::from_ptr(entry.short_options) }.to_bytes();
    visit_argp_options(options, |option| {
        if unsafe { _option_is_short(option) } != 0
            && keys.first().map(|&k| i32::from(k as ::core::ffi::c_char)) == Some(option.key)
        {
            keys = &keys[1..];
            true
        } else {
            false
        }
    }, visit)
}

unsafe extern "C" fn hol_entry_first_short(entry: *const hol_entry) -> ::core::ffi::c_char {
    unsafe { visit_argp_short(&*entry, |option, _| option.key) as ::core::ffi::c_char }
}

unsafe extern "C" fn hol_entry_first_long(entry: *const hol_entry) -> *const ::core::ffi::c_char {
    unsafe { argp_entry_options(&*entry) }.iter()
        .find(|option| !option.name.is_null() && option.flags & OPTION_HIDDEN == 0)
        .map_or(::core::ptr::null(), |option| option.name)
}

unsafe extern "C" fn hol_usage(list: *mut hol, stream: argp_fmtstream_t) {
    let count = unsafe { (*list).num_entries } as usize;
    if count == 0 {
        return;
    }
    let entries = unsafe { ::core::slice::from_raw_parts((*list).entries, count) };
    let mut short_keys = Vec::<u8>::with_capacity(unsafe { strlen((*list).short_options) } as usize + 1);
    for entry in entries {
        unsafe { visit_argp_short(entry, |option, real| {
            if option.arg.is_null() && real.arg.is_null() && (option.flags | real.flags) & OPTION_NO_USAGE == 0 {
                short_keys.push(option.key as u8);
            }
            0
        }) };
    }
    if !short_keys.is_empty() {
        short_keys.push(0);
        unsafe { argp_fmtstream_printf(stream, b" [-%s]\0".as_ptr().cast(), short_keys.as_ptr().cast::<::core::ffi::c_char>()) };
    }
    for entry in entries {
        unsafe { visit_argp_short(entry, |option, real| {
            usage_argful_short_opt(option, real, (*entry.argp).argp_domain, stream.cast())
        }) };
    }
    for entry in entries {
        let options = unsafe { argp_entry_options(entry) };
        visit_argp_options(options, |option| !option.name.is_null(), |option, real| unsafe {
            usage_long_opt(option, real, (*entry.argp).argp_domain, stream.cast())
        });
    }
}
