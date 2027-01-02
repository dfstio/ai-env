//! Who may knock at the relay's ports, and how a port is opened.
//!
//! The relay has no public address. The workers and the Mac come through the bastion, so all of them have its one address,
//! and all MicroVMs have the one interface of their connector. An address therefore says which of the two sides a caller is
//! on ([`Callers`]) and nothing more: no limit counts by it, and the logs have the side's word.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::config::{BASTION, PRIVATE_PEERS};

/// The networks of [`Callers`] at most.
const INSIDE_MAX: usize = 8;

/// The side that a connection comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Caller {
    /// The SSH server in front of the relay: a worker, or the Mac.
    Bastion,
    /// The MicroVMs' subnet.
    Inside,
}

impl Caller {
    /// What the logs and the status call it.
    pub fn word(self) -> &'static str {
        match self {
            Caller::Bastion => "bastion",
            Caller::Inside => "inside",
        }
    }
}

/// The two sides, as the relay's settings name them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Callers {
    bastion: Option<Ipv6Addr>,
    inside: Vec<ipnet::IpNet>,
}

impl Callers {
    /// From `get`, the environment: `AI_ENV_RELAY_PRIVATE_PEERS`, 1 to 8 networks with commas between them, and
    /// `AI_ENV_RELAY_BASTION`, one IPv6 address. Without the second nobody is the bastion.
    pub fn read(get: impl Fn(&str) -> Option<String>) -> Result<Callers, String> {
        let peers = get(PRIVATE_PEERS).ok_or_else(|| format!("{PRIVATE_PEERS} is missing"))?;
        let parts: Vec<&str> = peers.split(',').map(str::trim).collect();
        if parts.len() > INSIDE_MAX || parts.iter().any(|p| p.is_empty()) {
            return Err(format!("{PRIVATE_PEERS}: 1 to {INSIDE_MAX} comma-separated networks"));
        }
        let network = |p: &str| p.parse::<ipnet::IpNet>().map(|n| n.trunc()).map_err(|_| format!("{PRIVATE_PEERS}: {p:?} is not a network (a.b.c.d/n or a:b::/n)"));
        let inside = parts.into_iter().map(network).collect::<Result<_, _>>()?;
        let bastion = match get(BASTION) {
            None => None,
            // A mapped address is an IPv4 one to `of`, so the bastion would never be known by it.
            Some(v) => Some(v.trim().parse::<Ipv6Addr>().ok().filter(|ip| !ip.is_unspecified() && ip.to_ipv4_mapped().is_none()).ok_or_else(|| format!("{BASTION}: {v:?} is not one IPv6 address"))?),
        };
        Ok(Callers { bastion, inside })
    }

    /// Whose address `ip` is; an IPv4 one that a socket for both families gives as `::ffff:a.b.c.d` is that IPv4 address.
    /// None: a stranger, whose connection is closed before TLS.
    pub fn of(&self, ip: IpAddr) -> Option<Caller> {
        let ip = ip.to_canonical();
        if self.bastion.is_some_and(|bastion| ip == bastion) {
            return Some(Caller::Bastion);
        }
        self.inside.iter().any(|n| n.contains(&ip)).then_some(Caller::Inside)
    }
}

/// What the kernel answers when it has no such family of addresses at all (EAFNOSUPPORT); std has no name for it.
const NO_SUCH_FAMILY: i32 = if cfg!(target_os = "linux") { 97 } else { 47 };

/// One socket at `addr`, from `bind`. At `[::]` it takes the callers of both families, an IPv4 one as `::ffff:a.b.c.d`:
/// that is what Linux (`net.ipv6.bindv6only = 0`, which infra/relay/boot.sh sets) and macOS do unless told otherwise. A machine without IPv6 must not keep
/// the relay down: there it is the same port of `0.0.0.0`, with a warning. Any other fault stays what it is.
pub(crate) async fn open<T, F: Future<Output = io::Result<T>>>(addr: SocketAddr, bind: impl Fn(SocketAddr) -> F) -> io::Result<T> {
    match bind(addr).await {
        Err(e) if addr.ip() == Ipv6Addr::UNSPECIFIED && is_no_ipv6(&e) => {
            let instead = SocketAddr::from((Ipv4Addr::UNSPECIFIED, addr.port()));
            tracing::warn!("this machine has no IPv6 ({e}): {instead} instead of {addr}, for IPv4 callers only");
            bind(instead).await
        }
        done => done,
    }
}

fn is_no_ipv6(e: &io::Error) -> bool {
    e.raw_os_error() == Some(NO_SUCH_FAMILY) || e.kind() == io::ErrorKind::AddrNotAvailable
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn read(peers: Option<&str>, bastion: Option<&str>) -> Result<Callers, String> {
        Callers::read(|name| match name {
            PRIVATE_PEERS => peers.map(str::to_string),
            BASTION => bastion.map(str::to_string),
            _ => panic!("{name} is none of its two names"),
        })
    }

    /// The bastion is one address and not its network: a neighbour in the same /64 is a stranger.
    #[test]
    fn a_caller_is_the_bastion_or_a_microvm_or_a_stranger() {
        let callers = read(Some("2001:db8:0:1::/64, 10.42.1.0/24"), Some("2001:db8:0:9::17")).expect("good");
        for (ip, who) in [
            ("2001:db8:0:9::17", Some(Caller::Bastion)),
            ("2001:db8:0:9::18", None),
            ("2001:db8:0:9::", None),
            ("2001:db8:0:1::17", Some(Caller::Inside)),
            ("2001:db8:0:1:ffff:ffff:ffff:ffff", Some(Caller::Inside)),
            ("2001:db8:0:2::17", None),
            ("10.42.1.10", Some(Caller::Inside)),
            ("::ffff:10.42.1.10", Some(Caller::Inside)),
            ("::ffff:10.42.2.10", None),
            ("10.42.0.10", None),
            ("127.0.0.1", None),
            ("::1", None),
        ] {
            assert_eq!(callers.of(ip.parse().expect("an address")), who, "{ip}");
        }
        assert_eq!([Caller::Bastion, Caller::Inside].map(Caller::word), ["bastion", "inside"]);
    }

    /// Without a bastion its door admits nobody, and a bad setting never opens one.
    #[test]
    fn the_two_settings_of_the_callers_are_checked() {
        let none = read(Some("10.42.1.0/24"), None).expect("good");
        assert_eq!((none.of("2001:db8:0:9::17".parse().expect("an address")), none.of("::".parse().expect("an address"))), (None, None));
        for bad in ["", "10.42.0.9", "::ffff:10.42.0.9", "::", "2001:db8:0:9::17/128", "2001:db8:0:9::17,2001:db8:0:9::18", "[2001:db8:0:9::17]", "bastion"] {
            let why = read(Some("10.42.1.0/24"), Some(bad)).expect_err(bad);
            assert!(why.starts_with(BASTION), "{bad}: {why}");
        }
        let nine = (1..=9).map(|i| format!("10.42.{i}.0/24")).collect::<Vec<_>>().join(",");
        for bad in [None, Some(""), Some("10.42.1.0/33"), Some("10.42.1.0/24,"), Some("10.42.1.10"), Some(nine.as_str())] {
            let why = read(bad, Some("2001:db8:0:9::17")).expect_err("refused");
            assert!(why.starts_with(PRIVATE_PEERS), "{bad:?}: {why}");
        }
        assert!(read(Some(nine.rsplit_once(',').expect("nine").0), None).is_ok(), "eight");
    }

    /// A machine without IPv6: the socket cannot be made, or `::` is nobody's address there. Every other fault, and every
    /// fault of another address, is the caller's to hear.
    #[tokio::test]
    async fn without_ipv6_the_port_is_opened_for_ipv4() {
        let no_family = || io::Error::from_raw_os_error(NO_SUCH_FAMILY);
        let no_address = || io::Error::from(io::ErrorKind::AddrNotAvailable);
        let in_use = || io::Error::from(io::ErrorKind::AddrInUse);
        type Case<'a> = (&'a str, &'a dyn Fn() -> io::Error, &'a [&'a str], bool);
        let cases: [Case; 6] = [
            ("[::]:443", &no_family, &["[::]:443", "0.0.0.0:443"], true),
            ("[::]:8443", &no_address, &["[::]:8443", "0.0.0.0:8443"], true),
            ("[::]:443", &in_use, &["[::]:443"], false),
            ("[::1]:443", &no_family, &["[::1]:443"], false),
            ("0.0.0.0:443", &no_family, &["0.0.0.0:443"], false),
            ("0.0.0.0:443", &no_address, &["0.0.0.0:443"], false),
        ];
        for (addr, fault, tried, opened) in cases {
            let asked = Mutex::new(Vec::new());
            // The first bind fails, and a second one would do.
            let bind = |addr: SocketAddr| {
                let mut asked = asked.lock().expect("no panic");
                asked.push(addr.to_string());
                std::future::ready(if asked.len() == 1 { Err(fault()) } else { Ok(addr) })
            };
            let got = open(addr.parse().expect("an address"), bind).await;
            assert_eq!((got.is_ok(), asked.into_inner().expect("no panic").as_slice()), (opened, tried.iter().map(ToString::to_string).collect::<Vec<_>>().as_slice()), "{addr}: {}", fault());
        }
        // And when the second one fails too, its fault is the answer.
        let got = open("[::]:443".parse().expect("an address"), |addr| std::future::ready(Err::<(), _>(if addr.is_ipv6() { no_family() } else { in_use() }))).await;
        assert_eq!(got.expect_err("in use").kind(), io::ErrorKind::AddrInUse);
    }

    /// [`NO_SUCH_FAMILY`] is what this system says of a family it does not have, by its own words.
    #[test]
    fn the_kernels_number_for_no_such_family_is_right() {
        assert!(io::Error::from_raw_os_error(NO_SUCH_FAMILY).to_string().starts_with("Address family not supported"));
    }
}
