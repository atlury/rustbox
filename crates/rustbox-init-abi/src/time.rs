//! Keep elapsed time separate from filesystem and calendar timestamps.
pub use core::time::Duration;
use libc as c;

#[derive(Copy, Clone, Debug, PartialEq, Eq, Ord, PartialOrd)]
// A relative deadline can precede boot. Clamp elapsed durations, never instants.
pub struct Instant(i128);
#[derive(Copy, Clone, Debug, PartialEq, Eq, Ord, PartialOrd)]
pub struct SystemTime(pub(crate) i128);
pub const UNIX_EPOCH: SystemTime = SystemTime(0);

fn clock(which: c::clockid_t) -> c::timespec {
    let mut t = core::mem::MaybeUninit::uninit();
    // These clocks are mandatory on both supported Linux targets.
    assert_eq!(unsafe { c::clock_gettime(which, t.as_mut_ptr()) }, 0);
    unsafe { t.assume_init() }
}
impl Instant {
    pub fn now() -> Self {
        let t = clock(c::CLOCK_MONOTONIC);
        Self(SystemTime::from_parts(t.tv_sec, t.tv_nsec).0)
    }
    pub fn duration_since(self, other: Self) -> Duration {
        span(self.0.saturating_sub(other.0))
    }
    pub fn elapsed(self) -> Duration {
        Self::now().duration_since(self)
    }
}
impl core::ops::Add<Duration> for Instant {
    type Output = Self;
    fn add(self, d: Duration) -> Self {
        Self(self.0.saturating_add(d.as_nanos() as i128))
    }
}
impl core::ops::Sub<Duration> for Instant {
    type Output = Self;
    fn sub(self, d: Duration) -> Self {
        Self(self.0.saturating_sub(d.as_nanos() as i128))
    }
}
impl SystemTime {
    pub fn now() -> Self {
        let t = clock(c::CLOCK_REALTIME);
        Self::from_parts(t.tv_sec, t.tv_nsec)
    }
    pub(crate) fn from_parts(sec: i64, ns: i64) -> Self {
        Self(i128::from(sec) * 1_000_000_000 + i128::from(ns))
    }
    pub fn duration_since(self, other: Self) -> Result<Duration, ()> {
        if self < other { Err(()) } else { Ok(span(self.0.saturating_sub(other.0))) }
    }
}
pub fn sleep(d: Duration) {
    let mut t = c::timespec { tv_sec: d.as_secs() as _, tv_nsec: d.subsec_nanos() as _ };
    while unsafe { c::nanosleep(&raw const t, &raw mut t) } < 0 && crate::get_errno() == c::EINTR {}
}
impl core::ops::Sub<Instant> for Instant {
    type Output = Duration;
    fn sub(self, d: Instant) -> Duration {
        self.duration_since(d)
    }
}
impl core::ops::Add<Duration> for SystemTime {
    type Output = Self;
    fn add(self, d: Duration) -> Self {
        Self(self.0 + d.as_nanos() as i128)
    }
}

fn span(ns: i128) -> Duration {
    let n = ns.clamp(0, Duration::MAX.as_nanos() as i128);
    Duration::new((n / 1_000_000_000) as u64, (n % 1_000_000_000) as u32)
}
#[cfg(test)]
#[test]
fn deadlines_on_either_side_of_boot() {
    let now = Instant(1_000_000_000);
    let delay = Duration::from_secs(61);
    let prior = now - delay;
    assert_eq!(now - prior, delay);
    assert_eq!(prior - now, Duration::ZERO);
    assert_eq!(now + Duration::MAX - now, Duration::MAX);
}
