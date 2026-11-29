// SPDX-License-Identifier: LGPL-2.1-or-later
unsafe extern "C" fn exchange(
    argv: *mut *mut ::core::ffi::c_char,
    d: *mut _getopt_data,
) {
    let first = unsafe { (*d).__first_nonopt };
    let middle = unsafe { (*d).__last_nonopt };
    let end = unsafe { (*d).rpl_optind };
    if first < middle && middle < end {
        let start = unsafe { argv.offset(first as isize) };
        let len = (i64::from(end) - i64::from(first)) as usize;
        let shift = (i64::from(middle) - i64::from(first)) as usize;
        // getopt owns these consecutive argv slots. The strings themselves are opaque.
        let slots = unsafe { ::core::slice::from_raw_parts_mut(start, len) };
        slots.rotate_left(shift);
    }
    unsafe {
        (*d).__first_nonopt = first.wrapping_add(end.wrapping_sub(middle));
        (*d).__last_nonopt = end;
    }
}
