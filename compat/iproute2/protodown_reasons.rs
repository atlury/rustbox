// SPDX-License-Identifier: GPL-2.0-or-later
// The IPRoute2 directory reader retains its strdup results for the process lifetime.
fn protodown_names() -> &'static [Option<&'static CStr>; 32] {
    static NAMES: OnceLock<[Option<&'static CStr>; 32]> = OnceLock::new();
    NAMES.get_or_init(|| {
        let mut slots = [core::ptr::null_mut(); 32];
        unsafe {
            // IDs are 0..32 and the directory reader takes an inclusive maximum.
            rtnl_tab_initialize_dir(c"protodown_reasons.d".as_ptr(), slots.as_mut_ptr(), 31);
            slots.map(|slot| {
                if slot.is_null() { None } else { Some(CStr::from_ptr(slot)) }
            })
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn protodown_reason_n2a(id: i32, buf: *mut c_char, len: i32) -> i32 {
    if !(0..32).contains(&id) {
        return -1;
    }
    if numeric == 0 {
        if let Some(name) = protodown_names()[id as usize] {
            snprintf(buf, len as size_t, c"%s".as_ptr(), name.as_ptr());
            return 0;
        }
    }
    snprintf(buf, len as size_t, c"%d".as_ptr(), id);
    0
}

#[no_mangle]
pub unsafe extern "C" fn protodown_reason_a2n(id: *mut u32, arg: *const c_char) -> i32 {
    static CACHE: Mutex<(Option<&'static CStr>, c_ulong)> = Mutex::new((None, 0));
    let query = CStr::from_ptr(arg);
    let names = protodown_names();
    let mut cache = CACHE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if cache.0 == Some(query) {
        *id = cache.1 as u32;
        return 0;
    }
    if let Some(index) = names.iter().position(|name| *name == Some(query)) {
        *cache = (names[index], index as c_ulong);
        *id = index as u32;
        return 0;
    }
    let mut end = core::ptr::null_mut();
    let value = strtoul(arg, &mut end, 0);
    // Upstream updates the numeric half even on a failed parse and retains the name.
    cache.1 = value;
    if end.cast_const() == arg || end.cast_const() != query.to_bytes().as_ptr_range().end.cast() || value >= 32 {
        return -1;
    }
    *id = value as u32;
    0
}
