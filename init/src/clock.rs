//! The guest's clock follows the host's (docs/interface.md, "What the
//! init does", step 8a). A thread started after the process measures the
//! offset of `CLOCK_REALTIME` from the host's every 16 s through the KVM
//! PTP clock (a hypercall: no network, no server), or, without that
//! clock or while it fails, asks the next hop over SNTP ([`crate::ntp`]).
//! Offsets of 0.5 s or more are stepped, smaller ones go to the kernel's
//! PLL, which also marks the clock synchronized.
//!
//! As PID 1's thread it never panics (the panic hook powers the machine
//! off): every error is a value, logged once per change and retried at
//! the next round.
#![warn(clippy::arithmetic_side_effects)]

use crate::console::log;
use crate::ntp::{self, Exchange, Schedule};
use crate::sys::{self, time};
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::Duration;

/// Where the kernel lists the PTP clocks.
const PTP_CLASS: &str = "/sys/class/ptp";
/// The `clock_name` of the KVM PTP clock (`ptp_kvm`).
const KVM_PTP_NAME: &str = "KVM virtual PTP";
/// How often the PTP clock is measured.
const PTP_INTERVAL_MS: u64 = 16_000;
/// The measurement after a step, to hand the PLL its first offset soon.
const AFTER_STEP_MS: u64 = 1_000;
/// Samples of `PTP_SYS_OFFSET`.
const PTP_SAMPLES: u32 = 5;
/// PTP rounds that fail in a row before the next hop's NTP keeps time.
const PTP_FAILURES_FOR_NTP: u32 = 3;
/// Offsets from this size on are stepped: the kernel clamps `ADJ_OFFSET`
/// to ±0.5 s.
const STEP_NS: i128 = 500_000_000;
/// The kernel's limit of `maxerror` and `esterror` (`NTP_PHASE_LIMIT`),
/// in microseconds.
const MAX_ERROR_US: i128 = 16_000_000;
/// The PLL's time constant for 16 s updates.
const PTP_CONSTANT: i64 = 0;
/// At most one summary of further steps an hour.
const STEP_SUMMARY_MS: u64 = 3_600_000;

/// Where a correction came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Ptp,
    Ntp,
}

impl Source {
    fn name(self) -> &'static str {
        match self {
            Self::Ptp => "ptp",
            Self::Ntp => "ntp",
        }
    }
}

/// One measurement: the reference's time minus the system's, and its
/// uncertainty, in nanoseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample {
    pub offset_ns: i128,
    pub error_ns: i128,
}

/// What the keeper does to the world; the tests give a fake.
pub trait Env {
    /// Milliseconds on the monotonic clock.
    fn now_ms(&mut self) -> u64;
    fn sleep_ms(&mut self, ms: u64);
    fn random(&mut self) -> u64;
    fn log(&mut self, message: &str);
    /// Whether there is a KVM PTP clock.
    fn has_ptp(&self) -> bool;
    /// A measurement of the KVM PTP clock.
    fn ptp(&mut self) -> io::Result<Sample>;
    /// One SNTP exchange with the next hop.
    fn ntp(&mut self) -> Exchange;
    /// Moves `CLOCK_REALTIME` by `offset_ns`.
    fn step(&mut self, offset_ns: i128) -> io::Result<()>;
    /// Hands an offset to the kernel's PLL.
    fn adjust(&mut self, adjustment: &time::Adjustment) -> io::Result<()>;
}

/// An error logged once until it changes or the operation succeeds.
#[derive(Default)]
struct Once(Option<String>);

impl Once {
    fn failed(&mut self, env: &mut impl Env, what: &str, error: &io::Error) {
        let line = format!("{what} failed: {error}");
        if self.0.as_deref() != Some(line.as_str()) {
            env.log(&line);
            self.0 = Some(line);
        }
    }

    fn succeeded(&mut self) {
        self.0 = None;
    }
}

/// The step lines: the first step's, then at most one summary an hour.
#[derive(Default)]
struct Steps {
    first_logged: bool,
    count: u32,
    last_ms: i128,
    window_start_ms: u64,
}

impl Steps {
    fn stepped(&mut self, env: &mut impl Env, offset_ns: i128, now_ms: u64) {
        let ms = offset_ns / 1_000_000;
        if self.first_logged {
            self.count = self.count.saturating_add(1);
            self.last_ms = ms;
        } else {
            env.log(&format!("stepped the clock by {ms} ms"));
            self.first_logged = true;
            self.window_start_ms = now_ms;
        }
    }

    fn tick(&mut self, env: &mut impl Env, now_ms: u64) {
        if self.count > 0 && now_ms.saturating_sub(self.window_start_ms) >= STEP_SUMMARY_MS {
            env.log(&format!(
                "stepped the clock {} times in the last hour, last by {} ms",
                self.count, self.last_ms
            ));
            self.count = 0;
            self.window_start_ms = now_ms;
        }
    }
}

/// What a correction did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Applied {
    Stepped,
    Adjusted,
    Failed,
}

/// The time keeper: the source choice, the schedules and the corrections.
pub struct Keeper<E: Env> {
    env: E,
    next_ptp_ms: u64,
    ptp_failures: u32,
    /// The last PTP round stepped the clock.
    ptp_stepped: bool,
    ptp_error: Once,
    /// The NTP schedule while the next hop keeps time, with its next
    /// request.
    ntp: Option<(Schedule, u64)>,
    step_error: Once,
    adjust_error: Once,
    steps: Steps,
    /// The source of the last synchronization logged.
    synchronized: Option<Source>,
}

impl<E: Env> Keeper<E> {
    pub fn new(mut env: E) -> Self {
        let now = env.now_ms();
        let mut keeper = Self {
            next_ptp_ms: now,
            ptp_failures: 0,
            ptp_stepped: false,
            ptp_error: Once::default(),
            ntp: None,
            step_error: Once::default(),
            adjust_error: Once::default(),
            steps: Steps::default(),
            synchronized: None,
            env,
        };
        if !keeper.env.has_ptp() {
            keeper.start_ntp(now);
        }
        keeper
    }

    fn start_ntp(&mut self, now_ms: u64) {
        if self.ntp.is_none() {
            let delay = Schedule::first_delay_ms(self.env.random());
            self.ntp = Some((Schedule::new(), now_ms.saturating_add(delay)));
        }
    }

    /// Keeps time for ever.
    pub fn run(mut self) -> ! {
        loop {
            let wait = self.round();
            self.env.sleep_ms(wait);
        }
    }

    /// One round: what is due, then the milliseconds until the next.
    fn round(&mut self) -> u64 {
        let now = self.env.now_ms();
        if self.env.has_ptp() && now >= self.next_ptp_ms {
            self.ptp_round(now);
        }
        if let Some((_, due)) = self.ntp
            && now >= due
        {
            self.ntp_round(now);
        }
        self.steps.tick(&mut self.env, now);
        let mut next = u64::MAX;
        if self.env.has_ptp() {
            next = next.min(self.next_ptp_ms);
        }
        if let Some((_, due)) = self.ntp {
            next = next.min(due);
        }
        if next == u64::MAX {
            next = now.saturating_add(PTP_INTERVAL_MS);
        }
        next.saturating_sub(now)
    }

    fn ptp_round(&mut self, now: u64) {
        match self.env.ptp() {
            Ok(sample) => {
                self.ptp_error.succeeded();
                self.ptp_failures = 0;
                // The PTP clock is back: no more NTP.
                self.ntp = None;
                let applied = self.apply(Source::Ptp, sample, PTP_CONSTANT, now);
                // One quick round after a step, not a series: a renter's
                // daemon that disagrees would make a step every round.
                let stepped = applied == Applied::Stepped;
                let wait = if stepped && !self.ptp_stepped {
                    AFTER_STEP_MS
                } else {
                    PTP_INTERVAL_MS
                };
                self.ptp_stepped = stepped;
                self.next_ptp_ms = now.saturating_add(wait);
            }
            Err(error) => {
                self.ptp_error
                    .failed(&mut self.env, "measuring the KVM PTP clock", &error);
                self.ptp_failures = self.ptp_failures.saturating_add(1);
                if self.ptp_failures >= PTP_FAILURES_FOR_NTP {
                    self.start_ntp(now);
                }
                self.next_ptp_ms = now.saturating_add(PTP_INTERVAL_MS);
            }
        }
    }

    fn ntp_round(&mut self, now: u64) {
        let exchange = self.env.ntp();
        let Some((mut schedule, _)) = self.ntp.take() else {
            return;
        };
        let line = match exchange {
            Exchange::Answer(measurement) => {
                let sample = Sample {
                    offset_ns: measurement.offset_ns,
                    error_ns: measurement.root_distance_ns,
                };
                let applied = self.apply(Source::Ntp, sample, schedule.constant(), now);
                schedule.used(applied == Applied::Adjusted)
            }
            other => schedule.refused(other),
        };
        if let Some(line) = line {
            self.env.log(line);
        }
        let due = now.saturating_add(schedule.next_delay_ms(self.env.random()));
        self.ntp = Some((schedule, due));
    }

    /// Steps an offset of 0.5 s or more, hands a smaller one to the PLL.
    fn apply(&mut self, source: Source, sample: Sample, constant: i64, now: u64) -> Applied {
        let offset = sample.offset_ns;
        if offset.saturating_abs() >= STEP_NS {
            return match self.env.step(offset) {
                Ok(()) => {
                    self.step_error.succeeded();
                    self.steps.stepped(&mut self.env, offset, now);
                    Applied::Stepped
                }
                Err(error) => {
                    self.step_error
                        .failed(&mut self.env, "stepping the clock", &error);
                    Applied::Failed
                }
            };
        }
        let error_us = |ns: i128| (ns / 1000).clamp(0, MAX_ERROR_US);
        let adjustment = time::Adjustment {
            // Within ±0.5 s, so it fits.
            offset_ns: i64::try_from(offset).unwrap_or(0),
            constant,
            max_error_us: i64::try_from(error_us(
                offset.saturating_abs().saturating_add(sample.error_ns),
            ))
            .unwrap_or(0),
            est_error_us: i64::try_from(error_us(offset.saturating_abs())).unwrap_or(0),
        };
        match self.env.adjust(&adjustment) {
            Ok(()) => {
                self.adjust_error.succeeded();
                if self.synchronized != Some(source) {
                    self.env
                        .log(&format!("clock synchronized ({})", source.name()));
                    self.synchronized = Some(source);
                }
                Applied::Adjusted
            }
            Err(error) => {
                self.adjust_error
                    .failed(&mut self.env, "adjusting the clock", &error);
                Applied::Failed
            }
        }
    }
}

/// The best of `PTP_SYS_OFFSET`'s samples (system time before, device
/// time, system time after): the one with the shortest bracket, its offset
/// the device's time minus the bracket's midpoint.
fn best_sample(samples: &[(i128, i128, i128)]) -> Option<Sample> {
    samples
        .iter()
        .filter_map(|&(before, device, after)| {
            let bracket = after.checked_sub(before).filter(|bracket| *bracket >= 0)?;
            let midpoint = before.checked_add(bracket / 2)?;
            Some((bracket, device.checked_sub(midpoint)?))
        })
        .min_by_key(|(bracket, _)| *bracket)
        .map(|(bracket, offset_ns)| Sample {
            offset_ns,
            error_ns: bracket / 2,
        })
}

/// The device name (`ptp0`) of the KVM PTP clock under `class`, the
/// kernel's `/sys/class/ptp`.
fn find_kvm_ptp(class: &Path) -> Option<String> {
    let mut names: Vec<String> = fs::read_dir(class)
        .ok()?
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| name.starts_with("ptp"))
        .collect();
    names.sort();
    names.into_iter().find(|name| {
        fs::read_to_string(class.join(name).join("clock_name"))
            .is_ok_and(|text| text.trim_end() == KVM_PTP_NAME)
    })
}

/// The KVM PTP clock, and whether `PTP_SYS_OFFSET_PRECISE` is still in use.
struct Ptp {
    fd: OwnedFd,
    precise: bool,
}

impl Ptp {
    fn measure(&mut self) -> io::Result<Sample> {
        if self.precise {
            match time::ptp_offset_precise(&self.fd) {
                Ok((device, system)) => {
                    return Ok(Sample {
                        offset_ns: device.saturating_sub(system),
                        error_ns: 0,
                    });
                }
                // Any error counts as a refusal for the rest of the boot:
                // a guest whose clocksource is not kvm-clock gets no
                // cross-timestamp, and the 5-sample path is accurate to
                // microseconds.
                Err(_) => self.precise = false,
            }
        }
        let samples = time::ptp_offset(&self.fd, PTP_SAMPLES)?;
        best_sample(&samples).ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
    }
}

/// The machine's own clock, PTP device and next hop.
struct System {
    ptp: Option<Ptp>,
    ntp: ntp::Client,
}

impl Env for System {
    fn now_ms(&mut self) -> u64 {
        sys::monotonic_ms()
    }

    fn sleep_ms(&mut self, ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }

    fn random(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        if time::random(&mut bytes).is_err() {
            let realtime = time::realtime_ns().unwrap_or(0);
            let low = u64::try_from(realtime.rem_euclid(1 << 64)).unwrap_or(0);
            return sys::monotonic_ms() ^ low;
        }
        u64::from_ne_bytes(bytes)
    }

    fn log(&mut self, message: &str) {
        log(message);
    }

    fn has_ptp(&self) -> bool {
        self.ptp.is_some()
    }

    fn ptp(&mut self) -> io::Result<Sample> {
        match &mut self.ptp {
            Some(ptp) => ptp.measure(),
            None => Err(io::Error::from(io::ErrorKind::NotFound)),
        }
    }

    fn ntp(&mut self) -> Exchange {
        let mut origin = [0u8; 8];
        origin.copy_from_slice(&self.random().to_ne_bytes());
        self.ntp.exchange(origin)
    }

    fn step(&mut self, offset_ns: i128) -> io::Result<()> {
        let now = time::realtime_ns()?;
        time::set_realtime_ns(now.saturating_add(offset_ns))
    }

    fn adjust(&mut self, adjustment: &time::Adjustment) -> io::Result<()> {
        time::adjust(adjustment)
    }
}

/// Starts the time keeper's thread; `gateway` is `gh.gw4`. Called after
/// the process is started: the init forks it while it has one thread. A
/// thread that cannot start is logged, and the boot goes on.
pub fn start(gateway: Ipv4Addr) {
    let spawned = std::thread::Builder::new()
        .name("clock".into())
        .spawn(move || {
            let ptp = find_kvm_ptp(Path::new(PTP_CLASS)).and_then(|name| {
                match time::open_device(&format!("/dev/{name}")) {
                    Ok(fd) => Some(Ptp { fd, precise: true }),
                    Err(error) => {
                        log(&format!("opening the KVM PTP clock failed: {error}"));
                        None
                    }
                }
            });
            if ptp.is_none() {
                log("no KVM PTP clock; keeping time from the next hop");
            }
            Keeper::new(System {
                ptp,
                ntp: ntp::Client::new(gateway),
            })
            .run()
        });
    if let Err(error) = spawned {
        log(&format!("starting the clock thread failed: {error}"));
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests;
