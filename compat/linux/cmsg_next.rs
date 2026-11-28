// SPDX-License-Identifier: LGPL-2.1-or-later
// Linux/glibc CMSG_NXTHDR. The caller supplies the backing control buffer.
#[inline]
unsafe extern "C" fn __cmsg_nxthdr(message: *mut msghdr, current: *mut cmsghdr) -> *mut cmsghdr {
    fn next_offset(start: usize, length: usize, capacity: usize, header: usize) -> Option<usize> {
        if length < header {
            return None;
        }
        let mask = ::core::mem::size_of::<usize>() - 1;
        let stride = length.checked_add(mask)? & !mask;
        let next = start.checked_add(stride)?;
        (next.checked_add(header)? <= capacity).then_some(next)
    }

    let control = unsafe { (*message).msg_control };
    let capacity = unsafe { (*message).msg_controllen };
    let header = ::core::mem::size_of::<cmsghdr>();
    let Some(start) = (current as usize).checked_sub(control as usize) else {
        return ::core::ptr::null_mut();
    };
    if capacity.saturating_sub(start) < header {
        return ::core::ptr::null_mut();
    }
    let length = unsafe { (*current).cmsg_len };
    match next_offset(start, length, capacity, header) {
        Some(next) => unsafe { control.cast::<u8>().add(next).cast() },
        None => ::core::ptr::null_mut(),
    }
}
