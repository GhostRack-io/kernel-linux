//! The clock: reading and setting `CLOCK_REALTIME`, the kernel's PLL
//! (`adjtimex`), random bytes, and the PTP clock's offset ioctls.

use super::{check, errno, ioctl};
use std::io;
use std::os::fd::{FromRawFd, OwnedFd};

const NANOS_PER_SECOND: i128 = 1_000_000_000;

/// `CLOCK_REALTIME` in nanoseconds since the Unix epoch.
pub fn realtime_ns() -> io::Result<i128> {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is a valid, writable timespec.
    check(unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &raw mut now) })?;
    Ok(timespec_ns(i128::from(now.tv_sec), i128::from(now.tv_nsec)))
}

fn timespec_ns(seconds: i128, nanos: i128) -> i128 {
    seconds
        .saturating_mul(NANOS_PER_SECOND)
        .saturating_add(nanos)
}

/// Sets `CLOCK_REALTIME` to `ns` nanoseconds since the Unix epoch.
pub fn set_realtime_ns(ns: i128) -> io::Result<()> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidInput);
    let seconds = ns.div_euclid(NANOS_PER_SECOND);
    let nanos = ns.rem_euclid(NANOS_PER_SECOND);
    // `time_t` by inference: its alias is deprecated on musl.
    let time = libc::timespec {
        tv_sec: seconds.try_into().map_err(|_| invalid())?,
        tv_nsec: nanos.try_into().map_err(|_| invalid())?,
    };
    // SAFETY: `time` is a valid timespec.
    check(unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &raw const time) }).map(drop)
}

/// What [`adjust`] hands the kernel's PLL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Adjustment {
    /// The clock's offset in nanoseconds, positive when it is behind.
    pub offset_ns: i64,
    /// The time constant (`STA_NANO`'s, without the 4 added for micro).
    pub constant: i64,
    /// The maximum and the estimated error, in microseconds.
    pub max_error_us: i64,
    pub est_error_us: i64,
}

/// Hands `adjustment` to the kernel's PLL: `ADJ_OFFSET | ADJ_NANO |
/// ADJ_STATUS | ADJ_TIMECONST | ADJ_MAXERROR | ADJ_ESTERROR` with status
/// `STA_PLL | STA_NANO`, which also clears `STA_UNSYNC` (and any leap
/// announcement).
pub fn adjust(adjustment: &Adjustment) -> io::Result<()> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidInput);
    // SAFETY: timex is plain data for which all zeroes is valid.
    let mut timex: libc::timex = unsafe { std::mem::zeroed() };
    timex.modes = libc::ADJ_OFFSET
        | libc::ADJ_NANO
        | libc::ADJ_STATUS
        | libc::ADJ_TIMECONST
        | libc::ADJ_MAXERROR
        | libc::ADJ_ESTERROR;
    timex.status = libc::STA_PLL | libc::STA_NANO;
    timex.offset = libc::c_long::try_from(adjustment.offset_ns).map_err(|_| invalid())?;
    timex.constant = libc::c_long::try_from(adjustment.constant).map_err(|_| invalid())?;
    timex.maxerror = libc::c_long::try_from(adjustment.max_error_us).map_err(|_| invalid())?;
    timex.esterror = libc::c_long::try_from(adjustment.est_error_us).map_err(|_| invalid())?;
    // SAFETY: `timex` is a valid, writable timex.
    check(unsafe { libc::adjtimex(&raw mut timex) }).map(drop)
}

/// Fills `buffer` with random bytes from the kernel.
pub fn random(buffer: &mut [u8]) -> io::Result<()> {
    let mut rest = buffer;
    while !rest.is_empty() {
        // SAFETY: the pointer and length describe the live slice `rest`.
        let read = unsafe { libc::getrandom(rest.as_mut_ptr().cast(), rest.len(), 0) };
        match usize::try_from(read) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            Ok(count) => rest = rest.get_mut(count..).unwrap_or_default(),
            Err(_) if errno().kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Err(errno()),
        }
    }
    Ok(())
}

/// Opens a character device read-only, close-on-exec.
pub fn open_device(path: &str) -> io::Result<OwnedFd> {
    let path = super::cstring(path)?;
    // SAFETY: `path` is a valid C string.
    let fd = check(unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) })?;
    // SAFETY: `fd` was just returned to us and is owned by nobody else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn ptp_ns(time: &libc::ptp_clock_time) -> i128 {
    timespec_ns(i128::from(time.sec), i128::from(time.nsec))
}

/// `PTP_SYS_OFFSET_PRECISE`: the device's time and `CLOCK_REALTIME` at
/// the same instant, in nanoseconds.
pub fn ptp_offset_precise(fd: &OwnedFd) -> io::Result<(i128, i128)> {
    // SAFETY: ptp_sys_offset_precise is plain data; all zeroes is valid.
    let mut request: libc::ptp_sys_offset_precise = unsafe { std::mem::zeroed() };
    ioctl(fd, libc::PTP_SYS_OFFSET_PRECISE, &mut request)?;
    Ok((ptp_ns(&request.device), ptp_ns(&request.sys_realtime)))
}

/// `PTP_SYS_OFFSET` with `samples` samples (at most 25): each one
/// `CLOCK_REALTIME` before, the device's time, `CLOCK_REALTIME` after, in
/// nanoseconds.
pub fn ptp_offset(fd: &OwnedFd, samples: u32) -> io::Result<Vec<(i128, i128, i128)>> {
    let samples = samples.min(libc::PTP_MAX_SAMPLES);
    // SAFETY: ptp_sys_offset is plain data; all zeroes is valid.
    let mut request: libc::ptp_sys_offset = unsafe { std::mem::zeroed() };
    request.n_samples = samples;
    ioctl(fd, libc::PTP_SYS_OFFSET, &mut request)?;
    let times: Vec<i128> = request.ts.iter().map(ptp_ns).collect();
    let count = usize::try_from(samples).unwrap_or(0);
    Ok(times
        .windows(3)
        .step_by(2)
        .take(count)
        .filter_map(|window| match window {
            [before, device, after] => Some((*before, *device, *after)),
            _ => None,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn realtime_is_after_2025() {
        assert!(realtime_ns().unwrap() > 1_735_689_600 * NANOS_PER_SECOND);
    }

    #[test]
    fn random_fills() {
        let mut a = [0u8; 16];
        let mut b = [0u8; 16];
        random(&mut a).unwrap();
        random(&mut b).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn a_missing_device_is_an_error() {
        assert!(open_device("/dev/ptp-not-there").is_err());
    }
}
