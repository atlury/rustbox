// SPDX-License-Identifier: GPL-3.0-or-later

use core::ffi::{CStr, c_char, c_int, c_void};
use core::ptr;
use rustbox_core::acl_xattr::{
    ACL_TEXT_SOME_EFFECTIVE, PosixAclEntry, acl_pack_entry, acl_unpack_id, acl_unpack_perm,
    acl_unpack_tag, decode_posix_acl_xattr, encode_posix_acl_xattr, format_acl_any_text,
    minimal_acl_from_mode, parse_acl_from_text, sort_acl_entries,
};
use rustbox_sys::{OsSys, Sys};

const ACL_TYPE_ACCESS: u32 = 0x8000;
const ACL_TYPE_DEFAULT: u32 = 0x4000;
const XATTR_ACL_ACCESS: &[u8] = b"system.posix_acl_access";
const XATTR_ACL_DEFAULT: &[u8] = b"system.posix_acl_default";

const ACL_HANDLE_MAGIC: u64 = 0x5242_585F_4143_4C31;
const EINVAL: c_int = 22;
const ENOMEM: c_int = 12;
const EACCES: c_int = 13;

#[cfg(target_os = "linux")]
const ENOTSUP: c_int = 95;
#[cfg(not(target_os = "linux"))]
const ENOTSUP: c_int = 45;

#[inline]
fn is_no_attr(err: i32) -> bool {
    #[cfg(target_os = "linux")]
    {
        err == 61 // ENODATA == ENOATTR on Linux
    }
    #[cfg(not(target_os = "linux"))]
    {
        err == 93 || err == 61 // ENOATTR / ENODATA on macOS
    }
}

unsafe extern "C" {
    fn malloc(size: usize) -> *mut c_void;
    fn free(ptr: *mut c_void);
    #[cfg(target_os = "linux")]
    fn __errno_location() -> *mut c_int;
    #[cfg(target_vendor = "apple")]
    fn __error() -> *mut c_int;
}

unsafe fn set_errno(err: c_int) {
    #[cfg(target_os = "linux")]
    unsafe {
        *__errno_location() = err;
    }
    #[cfg(target_vendor = "apple")]
    unsafe {
        *__error() = err;
    }
}

unsafe fn alloc_acl_handle(entries: &[PosixAclEntry]) -> *mut c_void {
    let total_bytes = 16usize.saturating_add(entries.len().saturating_mul(8));
    let raw = unsafe { malloc(total_bytes) } as *mut u8;
    if raw.is_null() {
        unsafe { set_errno(ENOMEM) };
        return ptr::null_mut();
    }
    unsafe {
        ptr::copy_nonoverlapping(ACL_HANDLE_MAGIC.to_le_bytes().as_ptr(), raw, 8);
        ptr::copy_nonoverlapping((entries.len() as u64).to_le_bytes().as_ptr(), raw.add(8), 8);
        for (i, e) in entries.iter().enumerate() {
            let word = acl_pack_entry(e.tag, e.perm as u16, e.id);
            ptr::copy_nonoverlapping(word.to_le_bytes().as_ptr(), raw.add(16 + i * 8), 8);
        }
    }
    raw.cast::<c_void>()
}

unsafe fn read_acl_handle(acl: *const c_void) -> Option<Vec<PosixAclEntry>> {
    if acl.is_null() {
        return None;
    }
    let raw = acl.cast::<u8>();
    let mut magic_bytes = [0u8; 8];
    let mut count_bytes = [0u8; 8];
    unsafe {
        ptr::copy_nonoverlapping(raw, magic_bytes.as_mut_ptr(), 8);
        ptr::copy_nonoverlapping(raw.add(8), count_bytes.as_mut_ptr(), 8);
    }
    if u64::from_le_bytes(magic_bytes) != ACL_HANDLE_MAGIC {
        return None;
    }
    let count = u64::from_le_bytes(count_bytes) as usize;
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let mut word_bytes = [0u8; 8];
        unsafe {
            ptr::copy_nonoverlapping(raw.add(16 + i * 8), word_bytes.as_mut_ptr(), 8);
        }
        let word = u64::from_le_bytes(word_bytes);
        entries.push(PosixAclEntry {
            tag: acl_unpack_tag(word),
            perm: acl_unpack_perm(word) as u8,
            id: acl_unpack_id(word),
        });
    }
    Some(entries)
}

unsafe fn alloc_c_string(bytes: &[u8]) -> *mut c_char {
    let raw = unsafe { malloc(bytes.len() + 1) } as *mut u8;
    if raw.is_null() {
        unsafe { set_errno(ENOMEM) };
        return ptr::null_mut();
    }
    unsafe {
        if !bytes.is_empty() {
            ptr::copy_nonoverlapping(bytes.as_ptr(), raw, bytes.len());
        }
        *raw.add(bytes.len()) = 0;
    }
    raw.cast::<c_char>()
}

fn xattr_name_for_type(type_0: u32) -> Option<&'static [u8]> {
    match type_0 {
        ACL_TYPE_ACCESS => Some(XATTR_ACL_ACCESS),
        ACL_TYPE_DEFAULT => Some(XATTR_ACL_DEFAULT),
        _ => None,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn rustbox_acl_private_acl_free(obj_p: *mut c_void) -> c_int {
    if obj_p.is_null() {
        unsafe { set_errno(EINVAL) };
        return -1;
    }
    unsafe { free(obj_p) };
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn rustbox_acl_private_acl_get_file(
    path_p: *const c_char,
    type_0: u32,
) -> *mut c_void {
    if path_p.is_null() {
        unsafe { set_errno(EINVAL) };
        return ptr::null_mut();
    }
    let Some(xattr_name) = xattr_name_for_type(type_0) else {
        unsafe { set_errno(EINVAL) };
        return ptr::null_mut();
    };
    let path = unsafe { CStr::from_ptr(path_p) }.to_bytes();
    let sys = OsSys::new();
    match sys.xattr_get(path, xattr_name, true) {
        Ok(raw) if !raw.is_empty() => match decode_posix_acl_xattr(&raw) {
            Some(mut entries) => {
                sort_acl_entries(&mut entries);
                unsafe { alloc_acl_handle(&entries) }
            }
            None => {
                unsafe { set_errno(EINVAL) };
                ptr::null_mut()
            }
        },
        Ok(_) => unsafe { acl_fallback_from_stat(&sys, path, type_0) },
        Err(e) if is_no_attr(e) => unsafe { acl_fallback_from_stat(&sys, path, type_0) },
        Err(e) => {
            unsafe { set_errno(e) };
            ptr::null_mut()
        }
    }
}

unsafe fn acl_fallback_from_stat(sys: &OsSys, path: &[u8], type_0: u32) -> *mut c_void {
    let st = match sys.stat(path, true) {
        Ok(st) => st,
        Err(e) => {
            unsafe { set_errno(e) };
            return ptr::null_mut();
        }
    };
    let kind = st.mode & 0o170000;
    if kind == 0o120000 {
        unsafe { set_errno(ENOTSUP) };
        return ptr::null_mut();
    }
    if type_0 == ACL_TYPE_DEFAULT {
        if kind == 0o040000 {
            unsafe { alloc_acl_handle(&[]) }
        } else {
            unsafe { set_errno(EACCES) };
            ptr::null_mut()
        }
    } else {
        unsafe { alloc_acl_handle(&minimal_acl_from_mode(st.mode)) }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn rustbox_acl_private_acl_set_file(
    path_p: *const c_char,
    type_0: u32,
    acl: *mut c_void,
) -> c_int {
    if path_p.is_null() {
        unsafe { set_errno(EINVAL) };
        return -1;
    }
    let Some(entries) = (unsafe { read_acl_handle(acl) }) else {
        unsafe { set_errno(EINVAL) };
        return -1;
    };
    let Some(xattr_name) = xattr_name_for_type(type_0) else {
        unsafe { set_errno(EINVAL) };
        return -1;
    };
    let path = unsafe { CStr::from_ptr(path_p) }.to_bytes();
    let raw = encode_posix_acl_xattr(&entries);
    let mut sys = OsSys::new();
    match sys.xattr_set(path, xattr_name, &raw, 0, true) {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_errno(e) };
            -1
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn rustbox_acl_private_acl_delete_def_file(path_p: *const c_char) -> c_int {
    if path_p.is_null() {
        unsafe { set_errno(EINVAL) };
        return -1;
    }
    let path = unsafe { CStr::from_ptr(path_p) }.to_bytes();
    let mut sys = OsSys::new();
    match sys.xattr_remove(path, XATTR_ACL_DEFAULT, true) {
        Ok(()) => 0,
        Err(e) if is_no_attr(e) => 0,
        Err(e) => {
            unsafe { set_errno(e) };
            -1
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn rustbox_acl_private_acl_from_text(buf_p: *const c_char) -> *mut c_void {
    if buf_p.is_null() {
        unsafe { set_errno(EINVAL) };
        return ptr::null_mut();
    }
    let text = unsafe { CStr::from_ptr(buf_p) }.to_bytes();
    let sys = OsSys::new();
    let passwd = sys.read_file(b"/etc/passwd").unwrap_or_default();
    let group = sys.read_file(b"/etc/group").unwrap_or_default();
    match parse_acl_from_text(text, &passwd, &group) {
        Ok(entries) => unsafe { alloc_acl_handle(&entries) },
        Err(()) => {
            unsafe { set_errno(EINVAL) };
            ptr::null_mut()
        }
    }
}

unsafe fn to_any_text_impl(
    acl: *mut c_void,
    len_p: *mut isize,
    prefix: *const c_char,
    separator: c_char,
    suffix: Option<&[u8]>,
    options: c_int,
) -> *mut c_char {
    let Some(entries) = (unsafe { read_acl_handle(acl) }) else {
        unsafe { set_errno(EINVAL) };
        return ptr::null_mut();
    };
    let prefix_bytes = if prefix.is_null() {
        None
    } else {
        Some(unsafe { CStr::from_ptr(prefix) }.to_bytes())
    };
    let sys = OsSys::new();
    let (passwd, group) = if (options & rustbox_core::acl_xattr::ACL_TEXT_NUMERIC_IDS) == 0 {
        (
            sys.read_file(b"/etc/passwd").unwrap_or_default(),
            sys.read_file(b"/etc/group").unwrap_or_default(),
        )
    } else {
        (Vec::new(), Vec::new())
    };
    let formatted = format_acl_any_text(
        &entries,
        prefix_bytes,
        separator as u8,
        suffix,
        options,
        &passwd,
        &group,
    );
    let out = unsafe { alloc_c_string(&formatted) };
    if !out.is_null() && !len_p.is_null() {
        unsafe { *len_p = formatted.len() as isize };
    }
    out
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn rustbox_acl_private_acl_to_any_text(
    acl: *mut c_void,
    prefix: *const c_char,
    separator: c_char,
    options: c_int,
) -> *mut c_char {
    unsafe { to_any_text_impl(acl, ptr::null_mut(), prefix, separator, None, options) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn rustbox_acl_private_acl_to_text(
    acl: *mut c_void,
    len_p: *mut isize,
) -> *mut c_char {
    unsafe {
        to_any_text_impl(
            acl,
            len_p,
            ptr::null(),
            b'\n' as c_char,
            Some(b"\n"),
            ACL_TEXT_SOME_EFFECTIVE,
        )
    }
}
