// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use alloc::vec::Vec;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TabParseError {
    SlashOnlyLast,
    PlusOnlyLast,
    SlashNotAtStart(Vec<u8>),
    PlusNotAtStart(Vec<u8>),
    TooLarge(Vec<u8>),
    InvalidChars(Vec<u8>),
    ZeroTabSize,
    NotAscending,
    MutuallyExclusive,
    TooFarApart,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TabStops {
    tab_size: u64,
    extend_size: u64,
    increment_size: u64,
    max_column_width: u64,
    tab_list: Vec<u64>,
}

impl TabStops {
    fn set_max_column_width(&mut self, width: u64) -> Result<(), TabParseError> {
        if self.max_column_width < width {
            if width > (isize::MAX as u64) {
                return Err(TabParseError::TooFarApart);
            }
            self.max_column_width = width;
        }
        Ok(())
    }

    pub fn add_tab_stop(&mut self, tabval: u64) -> Result<(), TabParseError> {
        let prev = self.tab_list.last().copied().unwrap_or(0);
        let width = tabval.saturating_sub(prev);
        self.tab_list.push(tabval);
        self.set_max_column_width(width)
    }

    fn set_extend_size(&mut self, tabval: u64) -> Result<(), TabParseError> {
        if self.extend_size != 0 {
            return Err(TabParseError::SlashOnlyLast);
        }
        self.extend_size = tabval;
        self.set_max_column_width(tabval)
    }

    fn set_increment_size(&mut self, tabval: u64) -> Result<(), TabParseError> {
        if self.increment_size != 0 {
            return Err(TabParseError::PlusOnlyLast);
        }
        self.increment_size = tabval;
        self.set_max_column_width(tabval)
    }

    pub fn parse_tab_stops(&mut self, stops: &[u8]) -> Result<(), TabParseError> {
        let mut have_tabval = false;
        let mut tabval: u64 = 0;
        let mut extend_tabval = false;
        let mut increment_tabval = false;
        let mut num_start: usize = 0;

        let mut i = 0;
        while i < stops.len() {
            let b = stops[i];
            if b == b',' || b == b' ' || b == b'\t' {
                if have_tabval {
                    if extend_tabval {
                        self.set_extend_size(tabval)?;
                    } else if increment_tabval {
                        self.set_increment_size(tabval)?;
                    } else {
                        self.add_tab_stop(tabval)?;
                    }
                }
                have_tabval = false;
            } else if b == b'/' {
                if have_tabval {
                    return Err(TabParseError::SlashNotAtStart(stops[i..].to_vec()));
                }
                extend_tabval = true;
                increment_tabval = false;
            } else if b == b'+' {
                if have_tabval {
                    return Err(TabParseError::PlusNotAtStart(stops[i..].to_vec()));
                }
                increment_tabval = true;
                extend_tabval = false;
            } else if b.is_ascii_digit() {
                if !have_tabval {
                    tabval = 0;
                    have_tabval = true;
                    num_start = i;
                }
                match tabval
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(u64::from(b - b'0')))
                {
                    Some(v) => tabval = v,
                    None => {
                        let mut end = num_start;
                        while end < stops.len() && stops[end].is_ascii_digit() {
                            end += 1;
                        }
                        return Err(TabParseError::TooLarge(stops[num_start..end].to_vec()));
                    }
                }
            } else {
                return Err(TabParseError::InvalidChars(stops[i..].to_vec()));
            }
            i += 1;
        }

        if have_tabval {
            if extend_tabval {
                self.set_extend_size(tabval)?;
            } else if increment_tabval {
                self.set_increment_size(tabval)?;
            } else {
                self.add_tab_stop(tabval)?;
            }
        }
        Ok(())
    }

    pub fn finalize(&mut self) -> Result<(), TabParseError> {
        let mut prev_tab = 0u64;
        for &t in &self.tab_list {
            if t == 0 {
                return Err(TabParseError::ZeroTabSize);
            }
            if t <= prev_tab {
                return Err(TabParseError::NotAscending);
            }
            prev_tab = t;
        }
        if self.increment_size != 0 && self.extend_size != 0 {
            return Err(TabParseError::MutuallyExclusive);
        }
        if self.tab_list.is_empty() {
            self.tab_size = if self.extend_size != 0 {
                self.extend_size
            } else if self.increment_size != 0 {
                self.increment_size
            } else {
                8
            };
            self.max_column_width = self.tab_size;
        } else if self.tab_list.len() == 1 && self.extend_size == 0 && self.increment_size == 0 {
            self.tab_size = self.tab_list[0];
        } else {
            self.tab_size = 0;
        }
        Ok(())
    }

    pub fn next_tab_column(&self, column: u64, tab_index: &mut usize) -> Option<(u64, bool)> {
        let mut last_tab = false;
        let tab_distance: u64;
        if self.tab_size != 0 {
            tab_distance = self.tab_size - (column % self.tab_size);
        } else {
            while *tab_index < self.tab_list.len() {
                let tab = self.tab_list[*tab_index];
                if column < tab {
                    return Some((tab, false));
                }
                *tab_index += 1;
            }
            if self.extend_size != 0 {
                tab_distance = self.extend_size - (column % self.extend_size);
            } else if self.increment_size != 0 {
                let end_tab = self.tab_list.last().copied().unwrap_or(0);
                tab_distance = self.increment_size - ((column - end_tab) % self.increment_size);
            } else {
                last_tab = true;
                tab_distance = 1;
            }
        }
        column.checked_add(tab_distance).map(|c| (c, last_tab))
    }

    pub fn max_column_width(&self) -> u64 {
        self.max_column_width
    }
}

/// Pure function matching `proofs/RustboxCore/Expand.lean::nextTabColumn`.
pub fn next_tab_column_spec(
    col: u64,
    tab_size: u64,
    extend_size: u64,
    increment_size: u64,
    tabs: &[u64],
) -> u64 {
    if tab_size != 0 {
        return col + (tab_size - (col % tab_size));
    }
    for &t in tabs {
        if col < t {
            return t;
        }
    }
    if extend_size != 0 {
        col + (extend_size - (col % extend_size))
    } else if increment_size != 0 {
        let end_tab = tabs.last().copied().unwrap_or(0);
        col + (increment_size - ((col - end_tab) % increment_size))
    } else {
        col + 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_advances_tab_stops() {
        let mut ts = TabStops::default();
        ts.parse_tab_stops(b"2,+4").unwrap();
        ts.finalize().unwrap();
        let mut idx = 0;
        assert_eq!(ts.next_tab_column(0, &mut idx), Some((2, false)));
        assert_eq!(ts.next_tab_column(2, &mut idx), Some((6, false)));
        assert_eq!(ts.next_tab_column(7, &mut idx), Some((10, false)));

        let mut ts2 = TabStops::default();
        ts2.parse_tab_stops(b"2,6").unwrap();
        ts2.finalize().unwrap();
        let mut idx2 = 0;
        assert_eq!(ts2.next_tab_column(7, &mut idx2), Some((8, true)));

        let mut ts3 = TabStops::default();
        ts3.parse_tab_stops(b"2,/4").unwrap();
        ts3.finalize().unwrap();
        let mut idx3 = 0;
        assert_eq!(ts3.next_tab_column(7, &mut idx3), Some((8, false)));
    }
}
