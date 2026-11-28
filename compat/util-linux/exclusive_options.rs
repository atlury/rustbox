// SPDX-License-Identifier: GPL-2.0-or-later
fn rustbox_exclusive_option<const N: usize>(
    option: i32,
    groups: &[[i32; 16]; N],
    states: &mut [i32; N],
) -> Option<i32> {
    for (group, state) in groups.iter().zip(states.iter_mut()) {
        if group[0] == 0 || group[0] > option {
            break;
        }
        for &member in group {
            if member == 0 || member > option {
                break;
            }
            if member == option {
                if *state == 0 {
                    *state = option;
                } else if *state != option {
                    return Some(*state);
                }
                break;
            }
        }
    }
    None
}
