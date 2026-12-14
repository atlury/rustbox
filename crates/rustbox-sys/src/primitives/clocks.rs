//! UTC conversion shared by the RTC client and the init timer.
use crate::{Fd, failure};
use alloc::{format, string::String};
use core::mem::MaybeUninit;

pub fn realtime() -> Result<(i64, i64), String> {
    super::clock(false).map_err(|e| format!("read clock: errno {e}"))
}
pub fn utc(seconds: i64) -> Result<[i32; 6], String> {
    let mut t = MaybeUninit::uninit();
    if unsafe { libc::gmtime_r(&seconds, t.as_mut_ptr()) }.is_null() {
        return Err(failure("UTC conversion"));
    }
    let t = unsafe { t.assume_init() };
    Ok([
        t.tm_year.checked_add(1900).ok_or("year overflow")?,
        t.tm_mon + 1,
        t.tm_mday,
        t.tm_hour,
        t.tm_min,
        t.tm_sec,
    ])
}

pub fn set_time(seconds: i64, nanos: i64) -> Result<(), String> {
    let ts = libc::timespec {
        tv_sec: seconds,
        tv_nsec: nanos,
    };
    if unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts) } != 0 {
        return Err(failure("set clock"));
    }
    Ok(())
}
/// Linux rtc_time uses the first nine signed int fields of struct tm.
pub fn rtc(write: bool) -> Result<i64, String> {
    let raw = unsafe {
        libc::open(
            c"/dev/rtc0".as_ptr(),
            libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_RDONLY,
        )
    };
    if raw < 0 {
        return Err(failure("open /dev/rtc0"));
    }
    let fd = Fd(raw);
    let mut tm: libc::tm = unsafe { core::mem::zeroed() };
    if write {
        let t = realtime()?.0;
        if unsafe { libc::gmtime_r(&t, &mut tm) }.is_null()
            || unsafe { libc::ioctl(fd.0, 0x4024700a, &tm) } < 0
        {
            return Err(failure("RTC_SET_TIME"));
        }
        Ok(t)
    } else {
        if unsafe { libc::ioctl(fd.0, 0x80247009u32 as libc::c_int, &mut tm) } < 0 {
            return Err(failure("RTC_RD_TIME"));
        }
        let saved = [
            tm.tm_year, tm.tm_mon, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec,
        ];
        let t = unsafe { libc::timegm(&mut tm) };
        if t < 0
            || saved
                != [
                    tm.tm_year, tm.tm_mon, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec,
                ]
        {
            return Err("invalid RTC time".into());
        }
        Ok(t)
    }
}
