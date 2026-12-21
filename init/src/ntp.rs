//! The time from the next hop: an SNTP client (RFC 4330) of the machine's
//! next hop, which serves it at `169.254.169.42` UDP 123, the address of
//! the guest info service. A machine that holds that address itself (a
//! router) asks its default gateway, `gh.gw4`, instead. [`crate::clock`]
//! uses it where there is no KVM PTP clock, or while that clock fails.
//!
//! One request a round, each on a new socket connected to the address
//! asked (so a new source port, and the kernel takes only that address's
//! answers), with a random transmit timestamp that the answer must carry
//! back as its origin.
#![warn(clippy::arithmetic_side_effects)]

use crate::sys::time;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::Duration;

/// The length of a request and of its answer: an NTP header without
/// extension fields.
pub const PACKET: usize = 48;
/// The port the next hop answers on.
pub const PORT: u16 = 123;
/// Where a guest's next hop answers (the guest info service's address).
pub const NEXT_HOP: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 42);

/// How long a request waits for its answer.
const RECEIVE_TIMEOUT: Duration = Duration::from_secs(1);
/// Seconds from 1900 (NTP's era 0) to the Unix epoch.
const NTP_UNIX_OFFSET: i128 = 2_208_988_800;
const NANOS_PER_SECOND: i128 = 1_000_000_000;
const MODE_CLIENT: u8 = 3;
const MODE_SERVER: u8 = 4;
const VERSION: u8 = 4;
/// The poll exponent a request names: 2^6 = 64 s.
const POLL: u8 = 6;
/// The leap indicator of an unsynchronized server.
const LEAP_UNSYNCHRONIZED: u8 = 3;
/// The stratum of an unsynchronized server.
const STRATUM_UNSYNCHRONIZED: u8 = 16;
/// The longest round trip an answer may have taken.
pub const MAX_ROUND_TRIP_NS: i128 = 100_000_000;
/// The largest root distance an answer may have (RFC 5905's `MAXDIST`).
pub const MAX_ROOT_DISTANCE_NS: i128 = 1_500_000_000;

/// Why an answer is not used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejected {
    /// Not 48 bytes, or not a server's answer (mode 4).
    NotAnAnswer,
    /// Its origin timestamp is not the request's transmit timestamp.
    WrongOrigin,
    /// Its transmit timestamp is zero.
    NoTransmit,
    /// Stratum 0: a kiss code.
    Kiss,
    /// Leap 3 or stratum 16: the server's own clock is not synchronized.
    Unsynchronized,
    /// A stratum above 16.
    Stratum,
    /// The round trip took 100 ms or more.
    RoundTrip,
    /// The root distance is 1.5 s or more.
    RootDistance,
}

/// What an exchange gave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exchange {
    /// A usable answer.
    Answer(Measurement),
    /// An answer that is not used.
    Rejected(Rejected),
    /// No answer in time, or the next hop is unreachable.
    Unanswered,
}

/// A usable answer's measurement.
#[allow(clippy::struct_field_names, reason = "every field is in nanoseconds")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Measurement {
    /// The next hop's clock minus this machine's, in nanoseconds.
    pub offset_ns: i128,
    /// The round trip without the server's own time, in nanoseconds.
    pub delay_ns: i128,
    /// The root distance: half the round trip and of the server's root
    /// delay, plus its root dispersion, in nanoseconds.
    pub root_distance_ns: i128,
}

/// An answer's fields, its timestamps in nanoseconds since the Unix epoch.
#[allow(clippy::struct_field_names, reason = "every field is in nanoseconds")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Answer {
    root_delay_ns: i128,
    root_dispersion_ns: i128,
    receive_ns: i128,
    transmit_ns: i128,
}

/// A client request (version 4, mode 3) whose transmit timestamp is
/// `origin`; every other field is zero.
pub fn request(origin: [u8; 8]) -> [u8; PACKET] {
    let mut packet = [0u8; PACKET];
    if let Some(first) = packet.first_mut() {
        *first = (VERSION << 3) | MODE_CLIENT;
    }
    if let Some(poll) = packet.get_mut(2) {
        *poll = POLL;
    }
    if let Some(transmit) = packet.get_mut(40..48) {
        transmit.copy_from_slice(&origin);
    }
    packet
}

fn field<const N: usize>(packet: &[u8], start: usize) -> [u8; N] {
    let mut out = [0u8; N];
    if let Some(bytes) = start.checked_add(N).and_then(|end| packet.get(start..end)) {
        out.copy_from_slice(bytes);
    }
    out
}

/// An NTP short (16.16 seconds) in nanoseconds.
fn short_ns(value: [u8; 4]) -> i128 {
    let value = i128::from(u32::from_be_bytes(value));
    value.saturating_mul(NANOS_PER_SECOND) >> 16
}

/// An NTP timestamp in nanoseconds since the Unix epoch, in the era that
/// puts it nearest `near_ns` (the local clock), so the answers of 2036 on
/// still read right.
fn timestamp_ns(value: [u8; 8], near_ns: i128) -> i128 {
    let value = u64::from_be_bytes(value);
    let seconds = i128::from(value >> 32);
    let fraction = i128::from(value & 0xFFFF_FFFF);
    let era_seconds: i128 = 1 << 32;
    let near_ntp = near_ns
        .div_euclid(NANOS_PER_SECOND)
        .saturating_add(NTP_UNIX_OFFSET);
    let difference = seconds
        .saturating_sub(near_ntp.rem_euclid(era_seconds))
        .rem_euclid(era_seconds);
    let difference = if difference >= era_seconds >> 1 {
        difference.saturating_sub(era_seconds)
    } else {
        difference
    };
    let unix_seconds = near_ntp
        .saturating_add(difference)
        .saturating_sub(NTP_UNIX_OFFSET);
    unix_seconds
        .saturating_mul(NANOS_PER_SECOND)
        .saturating_add(fraction.saturating_mul(NANOS_PER_SECOND) >> 32)
}

/// Checks an answer to the request with transmit timestamp `origin`; its
/// timestamps are read near `local_ns`.
fn parse(packet: &[u8], origin: [u8; 8], local_ns: i128) -> Result<Answer, Rejected> {
    if packet.len() != PACKET {
        return Err(Rejected::NotAnAnswer);
    }
    let first = packet.first().copied().unwrap_or(0);
    if first & 0b111 != MODE_SERVER {
        return Err(Rejected::NotAnAnswer);
    }
    if field::<8>(packet, 24) != origin {
        return Err(Rejected::WrongOrigin);
    }
    let transmit = field::<8>(packet, 40);
    if transmit == [0; 8] {
        return Err(Rejected::NoTransmit);
    }
    let leap = first >> 6;
    let stratum = packet.get(1).copied().unwrap_or(0);
    match stratum {
        0 => return Err(Rejected::Kiss),
        STRATUM_UNSYNCHRONIZED => return Err(Rejected::Unsynchronized),
        17.. => return Err(Rejected::Stratum),
        _ if leap == LEAP_UNSYNCHRONIZED => return Err(Rejected::Unsynchronized),
        _ => {}
    }
    Ok(Answer {
        root_delay_ns: short_ns(field(packet, 4)),
        root_dispersion_ns: short_ns(field(packet, 8)),
        receive_ns: timestamp_ns(field(packet, 32), local_ns),
        transmit_ns: timestamp_ns(transmit, local_ns),
    })
}

/// The measurement of `answer` to a request sent at `sent_ns` and
/// answered at `received_ns` (the local clock), or why it is not used.
fn measure(answer: &Answer, sent_ns: i128, received_ns: i128) -> Result<Measurement, Rejected> {
    let outbound = answer.receive_ns.saturating_sub(sent_ns);
    let inbound = answer.transmit_ns.saturating_sub(received_ns);
    let offset_ns = outbound.saturating_add(inbound) / 2;
    let server = answer.transmit_ns.saturating_sub(answer.receive_ns);
    let delay_ns = received_ns
        .saturating_sub(sent_ns)
        .saturating_sub(server)
        .max(0);
    if delay_ns >= MAX_ROUND_TRIP_NS {
        return Err(Rejected::RoundTrip);
    }
    let root_distance_ns = answer.root_delay_ns.saturating_add(delay_ns) / 2;
    let root_distance_ns = root_distance_ns.saturating_add(answer.root_dispersion_ns);
    if root_distance_ns >= MAX_ROOT_DISTANCE_NS {
        return Err(Rejected::RootDistance);
    }
    Ok(Measurement {
        offset_ns,
        delay_ns,
        root_distance_ns,
    })
}

/// The address a socket connected to a target has as its own.
pub type LocalAddress = Box<dyn FnMut(&UdpSocket) -> io::Result<SocketAddr> + Send>;

/// The client: where it asks, and how it learns the address a connected
/// socket took (the socket's own, injected by the tests).
pub struct Client {
    next_hop: Ipv4Addr,
    gateway: Ipv4Addr,
    port: u16,
    local_address: LocalAddress,
}

impl Client {
    /// A client of [`NEXT_HOP`], or of `gateway` (`gh.gw4`) while that
    /// address is the machine's own.
    pub fn new(gateway: Ipv4Addr) -> Self {
        Self::with(NEXT_HOP, gateway, PORT, Box::new(UdpSocket::local_addr))
    }

    fn with(next_hop: Ipv4Addr, gateway: Ipv4Addr, port: u16, local_address: LocalAddress) -> Self {
        Self {
            next_hop,
            gateway,
            port,
            local_address,
        }
    }

    /// A new socket connected to the next hop, or to the gateway when the
    /// connect shows the next hop's address is this machine's own (the
    /// kernel then takes it as the local address). Decided at every
    /// request: a router's own address there may come after the start.
    fn connect(&mut self) -> io::Result<UdpSocket> {
        let socket = connected(SocketAddrV4::new(self.next_hop, self.port))?;
        let own = matches!((self.local_address)(&socket)?, SocketAddr::V4(local) if *local.ip() == self.next_hop);
        if own {
            drop(socket);
            return connected(SocketAddrV4::new(self.gateway, self.port));
        }
        Ok(socket)
    }

    /// One request and its answer.
    pub fn exchange(&mut self, origin: [u8; 8]) -> Exchange {
        match self.try_exchange(origin) {
            Ok(exchange) => exchange,
            // No route, refused, timed out, or no socket: never an error
            // worth a line; the caller counts unanswered rounds.
            Err(_) => Exchange::Unanswered,
        }
    }

    fn try_exchange(&mut self, origin: [u8; 8]) -> io::Result<Exchange> {
        let socket = self.connect()?;
        socket.set_read_timeout(Some(RECEIVE_TIMEOUT))?;
        let sent_ns = time::realtime_ns()?;
        socket.send(&request(origin))?;
        // One byte more than an answer: a longer datagram fills it and is
        // refused as not an answer.
        let mut buffer = [0u8; PACKET + 1];
        let length = socket.recv(&mut buffer)?;
        let received_ns = time::realtime_ns()?;
        let packet = buffer.get(..length).unwrap_or_default();
        Ok(
            match parse(packet, origin, received_ns)
                .and_then(|answer| measure(&answer, sent_ns, received_ns))
            {
                Ok(measurement) => Exchange::Answer(measurement),
                Err(rejected) => Exchange::Rejected(rejected),
            },
        )
    }
}

fn connected(target: SocketAddrV4) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))?;
    socket.connect(target)?;
    Ok(socket)
}

/// The poll schedule: the first request after a random 0 to 5 s, then
/// every 16 s until the clock is synchronized, then every 64 s, each
/// interval ±10 % at random; unanswered rounds double it up to 1024 s.
#[derive(Debug)]
pub struct Schedule {
    /// A PLL write from an answer has been made.
    synchronized: bool,
    interval_s: u64,
    misses: u32,
    no_time_logged: bool,
    unsynchronized_logged: bool,
}

/// The longest interval, after unanswered rounds or a kiss code.
pub const LONGEST_S: u64 = 1024;
const SHORT_S: u64 = 16;
const LONG_S: u64 = 64;
/// The longest random start.
const START_MS: u64 = 5000;
/// Unanswered rounds in a row before the line saying so.
const MISSES_LOGGED: u32 = 3;

/// The schedule's log lines.
pub const NO_TIME: &str = "no time from the next hop";
pub const TIME_AGAIN: &str = "time from the next hop again";
pub const NEXT_HOP_UNSYNCHRONIZED: &str = "the next hop's clock is not synchronized";

impl Schedule {
    pub fn new() -> Self {
        Self {
            synchronized: false,
            interval_s: SHORT_S,
            misses: 0,
            no_time_logged: false,
            unsynchronized_logged: false,
        }
    }

    /// The delay before the first request, from a random number.
    pub fn first_delay_ms(random: u64) -> u64 {
        random.checked_rem(START_MS.saturating_add(1)).unwrap_or(0)
    }

    fn base_s(&self) -> u64 {
        if self.synchronized { LONG_S } else { SHORT_S }
    }

    /// The PLL time constant for the current interval: 0 for 16 s, 2
    /// for 64 s (`STA_NANO`'s, 2^(constant + 4) s).
    pub fn constant(&self) -> i64 {
        if self.synchronized { 2 } else { 0 }
    }

    /// The milliseconds until the next request, from a random number:
    /// the interval ±10 %.
    pub fn next_delay_ms(&self, random: u64) -> u64 {
        let per_mille = 900u64.saturating_add(random.checked_rem(201).unwrap_or(0));
        self.interval_s.saturating_mul(per_mille)
    }

    /// An answer used; `synchronized` when its PLL write was made. The
    /// line to log, if any.
    pub fn used(&mut self, synchronized: bool) -> Option<&'static str> {
        self.synchronized |= synchronized;
        self.misses = 0;
        self.unsynchronized_logged = false;
        self.interval_s = self.base_s();
        if std::mem::take(&mut self.no_time_logged) {
            return Some(TIME_AGAIN);
        }
        None
    }

    /// No answer, or one refused but for its root distance or its
    /// server's state.
    pub fn unanswered(&mut self) -> Option<&'static str> {
        self.misses = self.misses.saturating_add(1);
        self.interval_s = self
            .interval_s
            .max(self.base_s())
            .saturating_mul(2)
            .min(LONGEST_S);
        if self.misses == MISSES_LOGGED {
            self.no_time_logged = true;
            return Some(NO_TIME);
        }
        None
    }

    /// The next hop's clock is not synchronized: the interval stays, no
    /// back-off; logged once until an answer is used.
    pub fn next_hop_unsynchronized(&mut self) -> Option<&'static str> {
        self.misses = 0;
        self.interval_s = self.base_s();
        if std::mem::replace(&mut self.unsynchronized_logged, true) {
            None
        } else {
            Some(NEXT_HOP_UNSYNCHRONIZED)
        }
    }

    /// A kiss code: the longest interval.
    pub fn kissed(&mut self) {
        self.interval_s = LONGEST_S;
    }

    /// What an exchange means for the schedule, but for an answer (whose
    /// use the caller reports with [`Self::used`]). The line to log.
    pub fn refused(&mut self, exchange: Exchange) -> Option<&'static str> {
        match exchange {
            Exchange::Answer(_) | Exchange::Rejected(Rejected::RootDistance) => None,
            Exchange::Rejected(Rejected::Unsynchronized) => self.next_hop_unsynchronized(),
            Exchange::Rejected(Rejected::Kiss) => {
                self.kissed();
                None
            }
            Exchange::Rejected(_) | Exchange::Unanswered => self.unanswered(),
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::type_complexity
)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    const ORIGIN: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

    fn ntp_timestamp(unix_ns: i128) -> [u8; 8] {
        let seconds = (unix_ns.div_euclid(NANOS_PER_SECOND) + NTP_UNIX_OFFSET) as u64 & 0xFFFF_FFFF;
        let fraction = ((unix_ns.rem_euclid(NANOS_PER_SECOND) << 32) / NANOS_PER_SECOND) as u64;
        ((seconds << 32) | fraction).to_be_bytes()
    }

    /// The answer of the monorepo's responder
    /// (`crates/protocol/src/guest_info/time.rs`) to `request`, at `now_ns`.
    fn answer(request: &[u8], now_ns: i128) -> [u8; PACKET] {
        let mut reply = [0u8; PACKET];
        reply[0] = (request[0] & 0b0011_1000) | MODE_SERVER;
        reply[1] = 3;
        reply[2] = request[2];
        reply[3] = (-20i8).to_be_bytes()[0];
        reply[8..12].copy_from_slice(&0x0000_0042u32.to_be_bytes());
        reply[12..16].copy_from_slice(&[127, 127, 1, 0]);
        reply[16..24].copy_from_slice(&ntp_timestamp(now_ns));
        reply[24..32].copy_from_slice(&request[40..48]);
        reply[32..40].copy_from_slice(&ntp_timestamp(now_ns));
        reply[40..48].copy_from_slice(&ntp_timestamp(now_ns));
        reply
    }

    #[test]
    fn the_request_is_a_version_4_client_request() {
        let packet = request(ORIGIN);
        assert_eq!(packet.len(), 48);
        assert_eq!(packet[0], 0b00_100_011);
        assert_eq!(packet[2], 6);
        assert_eq!(&packet[40..48], &ORIGIN);
        assert!(
            packet[1..40]
                .iter()
                .enumerate()
                .all(|(i, b)| i == 1 || *b == 0)
        );
    }

    #[test]
    fn timestamps_read_in_the_nearest_era() {
        let now = 1_797_724_800 * NANOS_PER_SECOND + 250_000_000;
        assert_eq!(timestamp_ns(ntp_timestamp(now), now), now);
        // Era 1 (from 2036-02-07): its small seconds read after 2036.
        let later = 2_100_000_000 * NANOS_PER_SECOND;
        assert_eq!(
            timestamp_ns(ntp_timestamp(later), later + 5 * NANOS_PER_SECOND),
            later
        );
        assert_eq!(short_ns([0, 1, 0x80, 0]), 1_500_000_000);
    }

    fn parsed(edit: impl Fn(&mut [u8; PACKET])) -> Result<Answer, Rejected> {
        let now = 1_797_724_800 * NANOS_PER_SECOND;
        let mut packet = answer(&request(ORIGIN), now);
        edit(&mut packet);
        parse(&packet, ORIGIN, now)
    }

    #[test]
    fn each_check_refuses_its_answer() {
        assert!(parsed(|_| {}).is_ok());
        assert_eq!(
            parsed(|p| p[0] = (p[0] & !0b111) | 3),
            Err(Rejected::NotAnAnswer)
        );
        assert_eq!(parsed(|p| p[24] ^= 1), Err(Rejected::WrongOrigin));
        assert_eq!(parsed(|p| p[40..48].fill(0)), Err(Rejected::NoTransmit));
        assert_eq!(
            parsed(|p| p[0] |= 0b1100_0000),
            Err(Rejected::Unsynchronized)
        );
        assert_eq!(parsed(|p| p[1] = 16), Err(Rejected::Unsynchronized));
        assert_eq!(parsed(|p| p[1] = 0), Err(Rejected::Kiss));
        assert_eq!(parsed(|p| p[1] = 17), Err(Rejected::Stratum));
        let now = 1_797_724_800 * NANOS_PER_SECOND;
        let packet = answer(&request(ORIGIN), now);
        assert_eq!(
            parse(&packet[..47], ORIGIN, now),
            Err(Rejected::NotAnAnswer)
        );
        let mut long = packet.to_vec();
        long.push(0);
        assert_eq!(parse(&long, ORIGIN, now), Err(Rejected::NotAnAnswer));
    }

    #[test]
    fn the_offset_and_the_round_trip() {
        let t1 = 1_797_724_800 * NANOS_PER_SECOND;
        // The server is 2 s ahead; 10 ms each way; 1 ms inside it.
        let answer = Answer {
            root_delay_ns: 0,
            root_dispersion_ns: 1_000_000,
            receive_ns: t1 + 2_010_000_000,
            transmit_ns: t1 + 2_011_000_000,
        };
        let measured = measure(&answer, t1, t1 + 21_000_000).unwrap();
        assert_eq!(measured.offset_ns, 2_000_000_000);
        assert_eq!(measured.delay_ns, 20_000_000);
        assert_eq!(measured.root_distance_ns, 11_000_000);
        // Behind: the offset is negative.
        let behind = Answer {
            receive_ns: t1 - 990_000_000,
            transmit_ns: t1 - 989_000_000,
            ..answer
        };
        assert_eq!(
            measure(&behind, t1, t1 + 21_000_000).unwrap().offset_ns,
            -1_000_000_000
        );
        assert_eq!(
            measure(&answer, t1, t1 + 101_000_000),
            Err(Rejected::RoundTrip)
        );
        let far = Answer {
            root_dispersion_ns: 1_495_000_000,
            ..answer
        };
        assert_eq!(
            measure(&far, t1, t1 + 21_000_000),
            Err(Rejected::RootDistance)
        );
    }

    /// A fake server on `address` that answers each request with what
    /// `respond` makes of it (nothing for `None`), counting the requests.
    fn server(
        address: Ipv4Addr,
        respond: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + 'static,
    ) -> (u16, Arc<AtomicUsize>) {
        server_on(address, 0, respond)
    }

    /// [`server`] on `port` (0: any).
    fn server_on(
        address: Ipv4Addr,
        port: u16,
        respond: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + 'static,
    ) -> (u16, Arc<AtomicUsize>) {
        let socket = UdpSocket::bind(SocketAddrV4::new(address, port)).unwrap();
        let port = socket.local_addr().unwrap().port();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&count);
        thread::spawn(move || {
            let mut buffer = [0u8; 512];
            while let Ok((length, peer)) = socket.recv_from(&mut buffer) {
                seen.fetch_add(1, Ordering::SeqCst);
                if let Some(reply) = respond(&buffer[..length]) {
                    let _ = socket.send_to(&reply, peer);
                }
            }
        });
        (port, count)
    }

    fn now() -> i128 {
        time::realtime_ns().unwrap()
    }

    fn client(next_hop: Ipv4Addr, gateway: Ipv4Addr, port: u16) -> Client {
        Client::with(next_hop, gateway, port, Box::new(UdpSocket::local_addr))
    }

    #[test]
    fn an_answer_from_the_next_hop_is_measured() {
        let next_hop = Ipv4Addr::new(127, 0, 0, 2);
        let (port, count) = server(next_hop, |request| Some(answer(request, now()).to_vec()));
        let mut client = client(next_hop, Ipv4Addr::new(127, 0, 0, 3), port);
        let Exchange::Answer(measured) = client.exchange(ORIGIN) else {
            panic!("no answer");
        };
        assert!(measured.offset_ns.abs() < 50_000_000, "{measured:?}");
        assert!(measured.root_distance_ns < 50_000_000, "{measured:?}");
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_bad_answer_is_refused() {
        let next_hop = Ipv4Addr::new(127, 0, 0, 2);
        let cases: [(fn(&mut [u8; PACKET]), Rejected); 6] = [
            (|p| p[24] ^= 1, Rejected::WrongOrigin),
            (|p| p[40..48].fill(0), Rejected::NoTransmit),
            (|p| p[0] |= 0b1100_0000, Rejected::Unsynchronized),
            (|p| p[1] = 16, Rejected::Unsynchronized),
            (|p| p[1] = 0, Rejected::Kiss),
            (
                |p| p[8..12].copy_from_slice(&[0, 2, 0, 0]),
                Rejected::RootDistance,
            ),
        ];
        for (edit, want) in cases {
            let (port, _) = server(next_hop, move |request| {
                let mut reply = answer(request, now());
                edit(&mut reply);
                Some(reply.to_vec())
            });
            let mut client = client(next_hop, Ipv4Addr::new(127, 0, 0, 3), port);
            assert_eq!(client.exchange(ORIGIN), Exchange::Rejected(want));
        }
    }

    #[test]
    fn a_slow_answer_is_refused() {
        let next_hop = Ipv4Addr::new(127, 0, 0, 2);
        let (port, _) = server(next_hop, |request| {
            let reply = answer(request, now());
            thread::sleep(Duration::from_millis(150));
            Some(reply.to_vec())
        });
        let mut client = client(next_hop, Ipv4Addr::new(127, 0, 0, 3), port);
        assert_eq!(
            client.exchange(ORIGIN),
            Exchange::Rejected(Rejected::RoundTrip)
        );
    }

    #[test]
    fn silence_a_wrong_source_and_a_closed_port_are_unanswered() {
        let next_hop = Ipv4Addr::new(127, 0, 0, 2);
        let gateway = Ipv4Addr::new(127, 0, 0, 3);
        let (port, count) = server(next_hop, |_| None);
        assert_eq!(
            client(next_hop, gateway, port).exchange(ORIGIN),
            Exchange::Unanswered
        );
        assert_eq!(count.load(Ordering::SeqCst), 1);

        // The answer comes from another port than the one asked: the
        // connected socket never takes it.
        let other = UdpSocket::bind(SocketAddrV4::new(next_hop, 0)).unwrap();
        let socket = UdpSocket::bind(SocketAddrV4::new(next_hop, 0)).unwrap();
        let asked = socket.local_addr().unwrap().port();
        thread::spawn(move || {
            let mut buffer = [0u8; 512];
            while let Ok((length, peer)) = socket.recv_from(&mut buffer) {
                let _ = other.send_to(&answer(&buffer[..length], now()), peer);
            }
        });
        assert_eq!(
            client(next_hop, gateway, asked).exchange(ORIGIN),
            Exchange::Unanswered
        );

        // Nothing listens: refused, unanswered.
        let closed = UdpSocket::bind(SocketAddrV4::new(next_hop, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        assert_eq!(
            client(next_hop, gateway, closed).exchange(ORIGIN),
            Exchange::Unanswered
        );
    }

    #[test]
    fn the_target_is_chosen_at_every_request() {
        // 127.0.0.1 is the machine's own: a connect to it takes it as the
        // local address. 127.0.0.2's route has 127.0.0.1 as its source.
        let gateway = Ipv4Addr::new(127, 0, 0, 3);
        let (port, at_gateway) = server(gateway, |request| Some(answer(request, now()).to_vec()));
        let mut own = client(Ipv4Addr::LOCALHOST, gateway, port);
        assert!(matches!(own.exchange(ORIGIN), Exchange::Answer(_)));
        assert_eq!(at_gateway.load(Ordering::SeqCst), 1);

        // The next hop's address becomes the machine's own after the
        // start: the next request goes to the gateway.
        let next_hop = Ipv4Addr::new(127, 0, 0, 2);
        let socket = UdpSocket::bind(SocketAddrV4::new(next_hop, 0)).unwrap();
        let port_next = socket.local_addr().unwrap().port();
        drop(socket);
        let (port_gateway, at_gateway) = server_on(gateway, port_next, |request| {
            Some(answer(request, now()).to_vec())
        });
        assert_eq!(port_gateway, port_next);
        let (_, at_next_hop) = server_on(next_hop, port_next, |request| {
            Some(answer(request, now()).to_vec())
        });
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let mut client = Client::with(
            next_hop,
            gateway,
            port_next,
            Box::new(move |socket: &UdpSocket| {
                // From the second request on, the address is the guest's.
                if seen.fetch_add(1, Ordering::SeqCst) == 0 {
                    socket.local_addr()
                } else {
                    Ok(SocketAddr::V4(SocketAddrV4::new(next_hop, 40000)))
                }
            }),
        );
        assert!(matches!(client.exchange(ORIGIN), Exchange::Answer(_)));
        assert_eq!(
            (
                at_next_hop.load(Ordering::SeqCst),
                at_gateway.load(Ordering::SeqCst)
            ),
            (1, 0)
        );
        assert!(matches!(client.exchange(ORIGIN), Exchange::Answer(_)));
        assert_eq!(
            (
                at_next_hop.load(Ordering::SeqCst),
                at_gateway.load(Ordering::SeqCst)
            ),
            (1, 1)
        );
    }

    #[test]
    fn the_schedule_starts_at_random_and_jitters() {
        assert_eq!(Schedule::first_delay_ms(0), 0);
        assert_eq!(Schedule::first_delay_ms(5000), 5000);
        assert_eq!(Schedule::first_delay_ms(5001), 0);
        let schedule = Schedule::new();
        assert_eq!(schedule.next_delay_ms(0), 14_400);
        assert_eq!(schedule.next_delay_ms(100), 16_000);
        assert_eq!(schedule.next_delay_ms(200), 17_600);
        assert_eq!(schedule.constant(), 0);
    }

    #[test]
    fn the_schedule_backs_off_and_resets() {
        let mut schedule = Schedule::new();
        assert_eq!(schedule.unanswered(), None);
        assert_eq!(schedule.interval_s, 32);
        assert_eq!(schedule.unanswered(), None);
        assert_eq!(schedule.unanswered(), Some(NO_TIME));
        assert_eq!(schedule.interval_s, 128);
        for _ in 0..10 {
            assert_eq!(schedule.unanswered(), None);
        }
        assert_eq!(schedule.interval_s, LONGEST_S);
        assert_eq!(schedule.used(false), Some(TIME_AGAIN));
        assert_eq!(schedule.interval_s, 16);
        assert_eq!(schedule.used(true), None);
        assert_eq!(schedule.interval_s, 64);
        assert_eq!(schedule.constant(), 2);
        // Synchronized, a miss doubles from 64 s.
        assert_eq!(schedule.unanswered(), None);
        assert_eq!(schedule.interval_s, 128);
        assert_eq!(schedule.used(false), None);
        assert_eq!(schedule.interval_s, 64);
    }

    #[test]
    fn root_distance_and_an_unsynchronized_next_hop_do_not_back_off() {
        let mut schedule = Schedule::new();
        assert_eq!(
            schedule.refused(Exchange::Rejected(Rejected::RootDistance)),
            None
        );
        assert_eq!((schedule.interval_s, schedule.misses), (16, 0));
        assert_eq!(
            schedule.refused(Exchange::Rejected(Rejected::Unsynchronized)),
            Some(NEXT_HOP_UNSYNCHRONIZED)
        );
        assert_eq!(
            schedule.refused(Exchange::Rejected(Rejected::Unsynchronized)),
            None
        );
        assert_eq!(schedule.interval_s, 16);
        assert_eq!(schedule.used(true), None);
        assert_eq!(
            schedule.refused(Exchange::Rejected(Rejected::Unsynchronized)),
            Some(NEXT_HOP_UNSYNCHRONIZED)
        );
        assert_eq!(schedule.refused(Exchange::Rejected(Rejected::Kiss)), None);
        assert_eq!(schedule.interval_s, LONGEST_S);
        assert_eq!(
            schedule.refused(Exchange::Rejected(Rejected::WrongOrigin)),
            None
        );
        assert_eq!(schedule.misses, 1);
    }
}
