//! What the two open ports, the workers' and the messenger's, do about IPv6: how each is opened, and what is one address to
//! the counts. The allowlist and the logs have the whole address.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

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

/// What `ip` is to every limit, ban, bucket, count and "known" mark: an IPv4 address itself, an IPv6 address its /64. The
/// smallest network that a host gets is a /64, so by its whole address it would be somebody new with each connection.
pub(crate) fn counted_as(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() & !u128::from(u64::MAX)).into(),
        v4 => v4,
    }
}

/// The /48 that an IPv6 address is in, for the bucket that all strangers of a /48 have together; none for an IPv4 address.
/// One customer can have a whole /48, so its host could come from the next of 65,536 /64 with each connection. The /48 is
/// written as its `::1`, which [`counted_as`] gives for no address: both can be keys of one map.
pub(crate) fn site_of(ip: IpAddr) -> Option<IpAddr> {
    match ip.to_canonical() {
        IpAddr::V6(v6) => Some(Ipv6Addr::from_bits(v6.to_bits() >> 80 << 80 | 1).into()),
        IpAddr::V4(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn an_ipv6_address_counts_as_its_slash_64_and_an_ipv4_one_as_itself() {
        let ip = |s: &str| s.parse::<IpAddr>().expect("an address");
        for (given, counted) in [
            ("198.51.100.7", "198.51.100.7"),
            ("::ffff:198.51.100.7", "198.51.100.7"),
            ("2001:db8:1:2::", "2001:db8:1:2::"),
            ("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::"),
            ("2001:db8:1:2:ffff:ffff:ffff:ffff", "2001:db8:1:2::"),
            ("2001:db8:1:3::1", "2001:db8:1:3::"),
            ("::1", "::"),
        ] {
            assert_eq!(counted_as(ip(given)), ip(counted), "{given}");
        }
    }

    #[test]
    fn an_ipv6_address_has_its_slash_48_and_an_ipv4_one_none() {
        let ip = |s: &str| s.parse::<IpAddr>().expect("an address");
        for (given, site) in [
            ("198.51.100.7", None),
            ("::ffff:198.51.100.7", None),
            ("2001:db8:1::", Some("2001:db8:1::1")),
            ("2001:db8:1:ffff:ffff:ffff:ffff:ffff", Some("2001:db8:1::1")),
            ("2001:db8:2::", Some("2001:db8:2::1")),
        ] {
            assert_eq!(site_of(ip(given)), site.map(ip), "{given}");
            assert_ne!(site_of(ip(given)), Some(counted_as(ip(given))), "{given}");
        }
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
