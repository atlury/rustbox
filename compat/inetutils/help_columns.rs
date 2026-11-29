// SPDX-License-Identifier: LGPL-3.0-or-later
unsafe fn validate_uparams(state: *const argp_state, params: &uparams) {
    let columns = [params.short_opt_col, params.long_opt_col, params.doc_opt_col,
                   params.opt_doc_col, params.header_col, params.usage_indent];
    if let Some(index) = columns.iter().position(|&column| column >= params.rmargin) {
        // The upstream descriptor table starts with two Boolean settings.
        let name = unsafe { uparam_names[2 + index].name.as_ptr() };
        unsafe {
            argp_failure(state, 0, 0,
                         b"ARGP_HELP_FMT: %s value is less than or equal to %s\0".as_ptr().cast::<::core::ffi::c_char>(),
                         b"rmargin\0".as_ptr().cast::<::core::ffi::c_char>(), name);
        }
    } else {
        unsafe {
            uparams = *params;
            uparams.valid = 1;
        }
    }
}
