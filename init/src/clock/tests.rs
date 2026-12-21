//! The time keeper against a fake world: the source choice, the
//! corrections and the log lines.

use super::*;
use crate::ntp::{Measurement, Rejected};
use std::collections::VecDeque;

#[derive(Default)]
struct Fake {
    now_ms: u64,
    random: u64,
    logs: Vec<String>,
    /// None: no PTP clock.
    ptp: Option<VecDeque<io::Result<Sample>>>,
    ptp_calls: usize,
    ntp: VecDeque<Exchange>,
    ntp_calls: Vec<u64>,
    steps: Vec<i128>,
    step_errors: VecDeque<io::Error>,
    adjustments: Vec<time::Adjustment>,
    adjust_errors: VecDeque<io::Error>,
}

impl Env for &mut Fake {
    fn now_ms(&mut self) -> u64 {
        self.now_ms
    }

    fn sleep_ms(&mut self, ms: u64) {
        self.now_ms += ms;
    }

    fn random(&mut self) -> u64 {
        self.random
    }

    fn log(&mut self, message: &str) {
        self.logs.push(message.to_owned());
    }

    fn has_ptp(&self) -> bool {
        self.ptp.is_some()
    }

    fn ptp(&mut self) -> io::Result<Sample> {
        self.ptp_calls += 1;
        self.ptp
            .as_mut()
            .and_then(VecDeque::pop_front)
            .unwrap_or(Ok(Sample {
                offset_ns: 1000,
                error_ns: 500,
            }))
    }

    fn ntp(&mut self) -> Exchange {
        self.ntp_calls.push(self.now_ms);
        self.ntp.pop_front().unwrap_or(Exchange::Unanswered)
    }

    fn step(&mut self, offset_ns: i128) -> io::Result<()> {
        if let Some(error) = self.step_errors.pop_front() {
            return Err(error);
        }
        self.steps.push(offset_ns);
        Ok(())
    }

    fn adjust(&mut self, adjustment: &time::Adjustment) -> io::Result<()> {
        if let Some(error) = self.adjust_errors.pop_front() {
            return Err(error);
        }
        self.adjustments.push(*adjustment);
        Ok(())
    }
}

/// Runs rounds, sleeping as the keeper asks, until `until_ms`.
fn run(fake: &mut Fake, until_ms: u64) {
    let mut keeper = Keeper::new(&mut *fake);
    while keeper.env.now_ms < until_ms {
        let wait = keeper.round();
        keeper.env.sleep_ms(wait.max(1));
    }
}

fn answer(offset_ns: i128) -> Exchange {
    Exchange::Answer(Measurement {
        offset_ns,
        delay_ns: 200_000,
        root_distance_ns: 1_000_000,
    })
}

#[allow(clippy::unnecessary_wraps, reason = "a PTP result")]
fn sample(offset_ns: i128) -> io::Result<Sample> {
    Ok(Sample {
        offset_ns,
        error_ns: 2_000,
    })
}

#[test]
fn with_ptp_no_ntp_is_sent() {
    let mut fake = Fake {
        ptp: Some(VecDeque::new()),
        ..Fake::default()
    };
    run(&mut fake, 600_000);
    assert!(fake.ntp_calls.is_empty());
    // At once, then every 16 s.
    assert_eq!(fake.ptp_calls, 38);
    assert_eq!(fake.logs, ["clock synchronized (ptp)"]);
    let first = fake.adjustments[0];
    assert_eq!(
        first,
        time::Adjustment {
            offset_ns: 1000,
            constant: 0,
            max_error_us: 1,
            est_error_us: 1,
        }
    );
}

#[test]
fn ptp_failing_three_rounds_hands_over_to_ntp_and_takes_back() {
    let failures = (0..3).map(|_| Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP)));
    let mut fake = Fake {
        ptp: Some(failures.collect()),
        random: 1000,
        ntp: [answer(3_000_000)].into(),
        ..Fake::default()
    };
    let mut keeper = Keeper::new(&mut fake);
    for _ in 0..3 {
        let wait = keeper.round();
        keeper.env.sleep_ms(wait);
    }
    // Three failures at 0, 16 and 32 s; the NTP request at 32 s + 1 s.
    assert_eq!(keeper.env.now_ms, 33_000);
    assert!(keeper.env.ntp_calls.is_empty());
    let wait = keeper.round();
    assert_eq!(keeper.env.ntp_calls, [33_000]);
    keeper.env.sleep_ms(wait);
    // PTP works again at 48 s: no more NTP.
    keeper.round();
    assert_eq!(keeper.env.now_ms, 48_000);
    for _ in 0..20 {
        let wait = keeper.round();
        keeper.env.sleep_ms(wait);
    }
    assert_eq!(keeper.env.ntp_calls, [33_000]);
    assert_eq!(
        keeper.env.logs,
        [
            "measuring the KVM PTP clock failed: Operation not supported (os error 95)",
            "clock synchronized (ntp)",
            "clock synchronized (ptp)",
        ]
    );
}

#[test]
fn without_ptp_ntp_keeps_time_on_its_schedule() {
    let mut fake = Fake {
        random: 3_100,
        ntp: [
            Exchange::Unanswered,
            answer(-2_000_000),
            answer(-1_000_000),
            answer(500_000),
        ]
        .into(),
        ..Fake::default()
    };
    run(&mut fake, 200_000);
    // A random start (3.1 s), then the interval -1.5 % (3_100 % 201 is
    // 85): 32 s after a miss, 64 s once the clock is synchronized.
    assert_eq!(fake.ntp_calls[..4], [3_100, 34_620, 97_660, 160_700]);
    assert_eq!(fake.logs, ["clock synchronized (ntp)"]);
    assert_eq!(fake.adjustments[0].constant, 0);
    assert_eq!(fake.adjustments[0].offset_ns, -2_000_000);
    assert_eq!(fake.adjustments[0].max_error_us, 3_000);
    assert_eq!(fake.adjustments[1].constant, 2);
    assert_eq!(fake.ptp_calls, 0);
}

#[test]
fn ntp_polls_every_16_s_until_synchronized() {
    let mut fake = Fake {
        random: 100,
        ntp: [
            answer(-900_000_000),
            Exchange::Rejected(Rejected::Unsynchronized),
            answer(1_000),
            answer(1_000),
        ]
        .into(),
        ..Fake::default()
    };
    run(&mut fake, 120_000);
    // A step does not synchronize: 16 s on until the PLL write.
    assert_eq!(fake.ntp_calls[..4], [100, 16_100, 32_100, 96_100]);
    assert_eq!(fake.steps, [-900_000_000]);
}

#[test]
fn unanswered_rounds_back_off_and_log_once() {
    let mut fake = Fake {
        random: 100,
        ntp: [
            Exchange::Unanswered,
            Exchange::Rejected(Rejected::WrongOrigin),
            Exchange::Unanswered,
            Exchange::Unanswered,
            answer(1_000_000),
        ]
        .into(),
        ..Fake::default()
    };
    run(&mut fake, 600_000);
    assert_eq!(
        fake.ntp_calls[..6],
        [100, 32_100, 96_100, 224_100, 480_100, 544_100]
    );
    assert_eq!(
        fake.logs,
        [
            "no time from the next hop",
            "clock synchronized (ntp)",
            "time from the next hop again",
        ]
    );
}

#[test]
fn an_unsynchronized_next_hop_is_logged_once_without_back_off() {
    let mut fake = Fake {
        random: 100,
        ntp: [
            Exchange::Rejected(Rejected::Unsynchronized),
            Exchange::Rejected(Rejected::Unsynchronized),
            Exchange::Rejected(Rejected::RootDistance),
            answer(0),
        ]
        .into(),
        ..Fake::default()
    };
    run(&mut fake, 70_000);
    assert_eq!(fake.ntp_calls[..4], [100, 16_100, 32_100, 48_100]);
    assert_eq!(
        fake.logs,
        [
            "the next hop's clock is not synchronized",
            "clock synchronized (ntp)",
        ]
    );
}

#[test]
fn a_kiss_code_backs_off_to_the_longest_interval() {
    let mut fake = Fake {
        random: 100,
        ntp: [Exchange::Rejected(Rejected::Kiss)].into(),
        ..Fake::default()
    };
    run(&mut fake, 1_100_000);
    assert_eq!(fake.ntp_calls[..2], [100, 1_024_100]);
}

#[test]
fn half_a_second_is_stepped_less_is_slewed() {
    let mut fake = Fake {
        ptp: Some(
            [
                sample(-499_999_999),
                sample(500_000_000),
                sample(-700_000_000),
            ]
            .into(),
        ),
        ..Fake::default()
    };
    let mut keeper = Keeper::new(&mut fake);
    keeper.round();
    assert_eq!(keeper.env.adjustments[0].offset_ns, -499_999_999);
    assert!(keeper.env.steps.is_empty());
    keeper.env.now_ms = 16_000;
    assert_eq!(keeper.round(), 1_000);
    assert_eq!(keeper.env.steps, [500_000_000]);
    keeper.env.now_ms = 17_000;
    keeper.round();
    assert_eq!(keeper.env.steps, [500_000_000, -700_000_000]);
    assert_eq!(
        keeper.env.logs,
        ["clock synchronized (ptp)", "stepped the clock by 500 ms"]
    );
}

#[test]
fn further_steps_are_summed_up_once_an_hour() {
    let steps = (0..1000).map(|i| {
        sample(if i % 2 == 0 {
            2_000_000_000
        } else {
            -900_000_000
        })
    });
    let mut fake = Fake {
        ptp: Some(steps.collect()),
        ..Fake::default()
    };
    run(&mut fake, 7_300_000);
    // A step, one quick round (another step), then every 16 s.
    assert_eq!(fake.ptp_calls, 1 + 7_300_000 / 16_000 + 1);
    assert_eq!(fake.logs[0], "stepped the clock by 2000 ms");
    assert_eq!(
        fake.logs[1..],
        [
            "stepped the clock 226 times in the last hour, last by 2000 ms",
            "stepped the clock 225 times in the last hour, last by -900 ms",
        ]
    );
}

#[test]
fn errors_are_logged_once_per_change() {
    let mut fake = Fake {
        ptp: Some(
            [
                Err(io::Error::from_raw_os_error(libc::EIO)),
                sample(1_000),
                sample(1_000),
                sample(1_000),
                sample(2_000_000_000),
                sample(2_000_000_000),
                sample(2_000_000_000),
                sample(1_000),
            ]
            .into(),
        ),
        adjust_errors: [
            io::Error::from_raw_os_error(libc::EPERM),
            io::Error::from_raw_os_error(libc::EPERM),
            io::Error::from_raw_os_error(libc::EINVAL),
        ]
        .into(),
        step_errors: [
            io::Error::from_raw_os_error(libc::EPERM),
            io::Error::from_raw_os_error(libc::EPERM),
        ]
        .into(),
        ..Fake::default()
    };
    let mut keeper = Keeper::new(&mut fake);
    for _ in 0..8 {
        keeper.round();
        keeper.env.now_ms += 16_000;
    }
    assert_eq!(
        keeper.env.logs,
        [
            "measuring the KVM PTP clock failed: Input/output error (os error 5)",
            "adjusting the clock failed: Operation not permitted (os error 1)",
            "adjusting the clock failed: Invalid argument (os error 22)",
            "stepping the clock failed: Operation not permitted (os error 1)",
            "stepped the clock by 2000 ms",
            "clock synchronized (ptp)",
        ]
    );
}

#[test]
fn the_sample_with_the_shortest_bracket_wins() {
    assert_eq!(best_sample(&[]), None);
    let samples = [
        (1_000, 1_600, 2_000),
        (3_000, 3_100, 3_200),
        (5_000, 4_000, 4_900),
        (6_000, 6_300, 6_500),
    ];
    // The second: 200 ns wide, device 3_100 against the midpoint 3_100.
    assert_eq!(
        best_sample(&samples),
        Some(Sample {
            offset_ns: 0,
            error_ns: 100,
        })
    );
    // The device ahead of the system: a positive offset.
    assert_eq!(
        best_sample(&[(10, 2_000_000_020, 30)]),
        Some(Sample {
            offset_ns: 2_000_000_000,
            error_ns: 10,
        })
    );
    assert_eq!(best_sample(&[(10, 0, 30)]).unwrap().offset_ns, -20);
}

#[test]
fn a_refused_precise_offset_is_remembered() {
    let mut ptp = Ptp {
        fd: time::open_device("/dev/null").unwrap(),
        precise: true,
    };
    assert!(ptp.measure().is_err());
    assert!(!ptp.precise);
}

#[test]
fn the_kvm_clock_is_found_by_its_name() {
    let root = std::env::temp_dir().join(format!("ghostrack-init-test-{}-ptp", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    assert_eq!(find_kvm_ptp(&root), None);
    for (name, clock) in [
        ("ptp0", "some NIC\n"),
        ("ptp1", "KVM virtual PTP\n"),
        ("ptp2", "KVM virtual PTP\n"),
    ] {
        fs::create_dir_all(root.join(name)).unwrap();
        fs::write(root.join(name).join("clock_name"), clock).unwrap();
    }
    fs::create_dir_all(root.join("other")).unwrap();
    assert_eq!(find_kvm_ptp(&root).as_deref(), Some("ptp1"));
    fs::write(root.join("ptp1").join("clock_name"), "KVM virtual PTP 2\n").unwrap();
    assert_eq!(find_kvm_ptp(&root).as_deref(), Some("ptp2"));
    fs::remove_dir_all(&root).unwrap();
}
