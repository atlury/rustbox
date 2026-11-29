// SPDX-License-Identifier: LGPL-3.0-or-later
pub unsafe extern "C" fn _argp_input(
    argp: *const argp,
    state: *const argp_state,
) -> *mut ::core::ffi::c_void {
    if state.is_null() { return NULL_0; }
    let parser = (*state).pstate.cast::<parser>();
    let (begin, end) = ((*parser).groups, (*parser).egroup);
    if begin >= end { return NULL_0; }
    // GNU convert_options initializes every group in this allocation before advancing egroup.
    let groups = ::core::slice::from_raw_parts(begin, end.offset_from(begin) as usize);
    groups.iter().find(|group| group.argp == argp).map_or(NULL_0, |group| group.input)
}
