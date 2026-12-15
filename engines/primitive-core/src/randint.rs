// SPDX-License-Identifier: GPL-3.0-or-later

extern crate alloc;

use crate::fxhash::FxMap;
use alloc::vec;
use alloc::vec::Vec;

/// Modular rejection-sampling state matching gnulib `lib/randint.c`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RandintState {
    pub randnum: u64,
    pub randmax: u64,
}

impl RandintState {
    /// Consume random bytes from `read_bytes` to generate an unbiased integer in `0..=genmax`.
    pub fn genmax<F>(&mut self, genmax: u64, mut read_bytes: F) -> Result<u64, i32>
    where
        F: FnMut(&mut [u8]) -> Result<(), i32>,
    {
        let mut randnum = self.randnum;
        let mut randmax = self.randmax;

        loop {
            if randmax < genmax {
                let mut count = 0usize;
                let mut rmax = randmax;
                loop {
                    rmax = rmax.wrapping_shl(8).wrapping_add(255);
                    count += 1;
                    if rmax >= genmax || count == 8 {
                        break;
                    }
                }
                let mut buf = [0u8; 8];
                read_bytes(&mut buf[..count])?;
                let mut k = 0usize;
                while k < count {
                    randnum = randnum.wrapping_shl(8).wrapping_add(u64::from(buf[k]));
                    randmax = randmax.wrapping_shl(8).wrapping_add(255);
                    k += 1;
                }
            }

            if randmax == genmax {
                self.randnum = 0;
                self.randmax = 0;
                return Ok(randnum);
            } else {
                // `genmax < randmax <= u64::MAX`, so `genmax + 1` cannot overflow `u64`.
                let choices = genmax + 1;
                let excess_choices = randmax - genmax;
                let unusable_choices = excess_choices % choices;
                let last_usable_choice = randmax - unusable_choices;
                let reduced_randnum = randnum % choices;

                if randnum <= last_usable_choice {
                    self.randnum = randnum / choices;
                    self.randmax = excess_choices / choices;
                    return Ok(reduced_randnum);
                }

                randnum = reduced_randnum;
                randmax = unusable_choices - 1;
            }
        }
    }

    /// Generate an unbiased integer in `0..choices` (`choices >= 1`).
    pub fn choose<F>(&mut self, choices: u64, read_bytes: F) -> Result<u64, i32>
    where
        F: FnMut(&mut [u8]) -> Result<(), i32>,
    {
        debug_assert!(choices >= 1);
        self.genmax(choices - 1, read_bytes)
    }
}

/// Exact port of gnulib `lib/randperm.c::randperm_bound`.
pub fn randperm_bound(h: usize, n: usize) -> usize {
    let bit_width = if n == 0 {
        0usize
    } else {
        (usize::BITS - n.leading_zeros()) as usize
    };
    let lg_n = bit_width + 1;
    let Some(ar) = (lg_n as u64).checked_mul(h as u64) else {
        return usize::MAX;
    };
    let bound = (ar / 8) + u64::from(ar % 8 != 0);
    usize::try_from(bound).unwrap_or(usize::MAX)
}

/// Exact port of gnulib `lib/randperm.c::randperm_new`.
pub fn randperm_new<F>(
    state: &mut RandintState,
    h: usize,
    n: usize,
    mut read_bytes: F,
) -> Result<Vec<usize>, i32>
where
    F: FnMut(&mut [u8]) -> Result<(), i32>,
{
    match h {
        0 => Ok(Vec::new()),
        1 => {
            let v0 = state.choose(n as u64, &mut read_bytes)? as usize;
            Ok(vec![v0])
        }
        _ => {
            let sparse = (n >= 128 * 1024) && (n / h >= 32);
            if sparse {
                let mut sv: FxMap<usize, usize> = FxMap::with_capacity(h.saturating_mul(2));
                let mut v = Vec::with_capacity(h);
                let mut i = 0usize;
                while i < h {
                    let j = i + (state.choose((n - i) as u64, &mut read_bytes)? as usize);
                    let v1 = sv.remove(&i).unwrap_or(i);
                    let v2 = if j == i {
                        v1
                    } else {
                        sv.remove(&j).unwrap_or(j)
                    };
                    sv.insert(i, v2);
                    if j != i {
                        sv.insert(j, v1);
                    }
                    v.push(v2);
                    i += 1;
                }
                Ok(v)
            } else {
                let mut v: Vec<usize> = (0..n).collect();
                let mut i = 0usize;
                while i < h {
                    let j = i + (state.choose((n - i) as u64, &mut read_bytes)? as usize);
                    v.swap(i, j);
                    i += 1;
                }
                v.truncate(h);
                Ok(v)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_lean_randperm_bound_and_rejection() {
        assert_eq!(randperm_bound(0, 10), 0);
        assert_eq!(randperm_bound(3, 5), 2);
        assert_eq!(randperm_bound(7, 21), 6);
        assert_eq!(randperm_bound(1, 1), 1);
        assert_eq!(randperm_bound(0, 0), 0);

        let mut seq = 0u8;
        let mut st = RandintState::default();
        let perm = randperm_new(&mut st, 4, 4, |buf| {
            for b in buf {
                *b = seq;
                seq = seq.wrapping_add(1);
            }
            Ok(())
        })
        .unwrap();
        let mut sorted = perm.clone();
        sorted.sort();
        assert_eq!(sorted, vec![0, 1, 2, 3]);
    }
}
