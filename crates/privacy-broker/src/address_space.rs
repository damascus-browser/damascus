//! IP address spaces for the WebTransport private-network guard, modelled on the browsers'
//! Private (Local) Network Access rule: a connection is refused when its destination lies in
//! a more private address space than the page that initiates it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::{Host, Url};

/// An address space, ordered from least to most private.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AddressSpace {
    /// Globally reachable addresses.
    Public,
    /// Addresses that only mean something on a local network: RFC 1918, CGNAT, link-local,
    /// IPv6 unique-local, and multicast, broadcast and reserved ranges.
    Private,
    /// The local machine: loopback and the unspecified address.
    Loopback,
}

impl AddressSpace {
    /// Whether a page in the `initiator` address space may open a connection to this one:
    /// only when this destination is not more private than the initiator.
    #[must_use]
    pub fn is_reachable_from(self, initiator: AddressSpace) -> bool {
        self <= initiator
    }
}

/// The address space of an IP address that a connection is made to. IPv6 forms that carry
/// an IPv4 address (IPv4-mapped, IPv4-translated, IPv4-compatible, NAT64, 6to4, Teredo) are
/// classified by that IPv4 address, so that none of them is a way around the rule.
#[must_use]
pub fn address_space_of_ip(ip: IpAddr) -> AddressSpace {
    match ip {
        IpAddr::V4(v4) => address_space_of_ipv4(v4),
        IpAddr::V6(v6) => address_space_of_ipv6(v6, true),
    }
}

fn address_space_of_ipv4(ip: Ipv4Addr) -> AddressSpace {
    let [a, b, c, _] = ip.octets();
    // 127.0.0.0/8, and 0.0.0.0/8 ("this host on this network", which reaches local services).
    if a == 127 || a == 0 {
        return AddressSpace::Loopback;
    }
    let private = a == 10                               // 10.0.0.0/8
        || (a == 172 && (16..=31).contains(&b))         // 172.16.0.0/12
        || (a == 192 && b == 168)                       // 192.168.0.0/16
        || (a == 100 && (64..=127).contains(&b))        // 100.64.0.0/10 (CGNAT)
        || (a == 169 && b == 254)                       // 169.254.0.0/16 (link-local)
        || (a == 192 && b == 0 && c == 0)               // 192.0.0.0/24 (IETF protocol assignments)
        || (a == 198 && (18..=19).contains(&b))         // 198.18.0.0/15 (benchmarking)
        || a >= 224; // 224.0.0.0/4 multicast, 240.0.0.0/4 reserved, 255.255.255.255 broadcast
    if private {
        AddressSpace::Private
    } else {
        AddressSpace::Public
    }
}

/// `follow_embedded_ipv4` is set for destinations. For the host of a page it is not: an
/// address that merely carries an IPv4 address must never make a page count as more private
/// than public, which would let it reach more.
fn address_space_of_ipv6(ip: Ipv6Addr, follow_embedded_ipv4: bool) -> AddressSpace {
    let segments = ip.segments();
    let embedded_ipv4 = |high: u16, low: u16| {
        if !follow_embedded_ipv4 {
            return AddressSpace::Public;
        }
        let [a, b] = high.to_be_bytes();
        let [c, d] = low.to_be_bytes();
        address_space_of_ipv4(Ipv4Addr::new(a, b, c, d))
    };
    // ::1, and :: (the unspecified address).
    if ip.is_loopback() || ip.is_unspecified() {
        return AddressSpace::Loopback;
    }
    match segments {
        // ::ffff:a.b.c.d (IPv4-mapped) and ::a.b.c.d (IPv4-compatible, deprecated).
        [0, 0, 0, 0, 0, 0xffff, high, low] | [0, 0, 0, 0, 0, 0, high, low] => {
            embedded_ipv4(high, low)
        }
        // ::ffff:0:a.b.c.d (IPv4-translated, SIIT).
        [0, 0, 0, 0, 0xffff, 0, high, low] => embedded_ipv4(high, low),
        // 2001::/32 (Teredo): the server's IPv4 address follows the prefix, and the client's
        // is in the last 32 bits, inverted. The more private of the two decides.
        [0x2001, 0, server_high, server_low, _, _, client_high, client_low] => {
            embedded_ipv4(server_high, server_low).max(embedded_ipv4(!client_high, !client_low))
        }
        // 64:ff9b::/96 (NAT64 well-known prefix).
        [0x0064, 0xff9b, 0, 0, 0, 0, high, low] => embedded_ipv4(high, low),
        // 64:ff9b:1::/48 (NAT64 local-use prefix): only meaningful on the local network.
        [0x0064, 0xff9b, 0x0001, ..] => AddressSpace::Private,
        // 2002::/16 (6to4): the IPv4 address follows the prefix.
        [0x2002, high, low, ..] => embedded_ipv4(high, low),
        // fc00::/7 unique-local, fe80::/10 link-local, fec0::/10 site-local (deprecated),
        // ff00::/8 multicast.
        [first, ..]
            if first & 0xfe00 == 0xfc00
                || first & 0xffc0 == 0xfe80
                || first & 0xffc0 == 0xfec0
                || first & 0xff00 == 0xff00 =>
        {
            AddressSpace::Private
        }
        _ => AddressSpace::Public,
    }
}

/// The address space of the page behind a serialized origin or URL, judged by its host alone.
///
/// Only `http:` and `https:` hosts that are IP literals or `localhost` names can be more
/// private than public, and an IPv6 literal that only carries an IPv4 address (IPv4-mapped,
/// NAT64, 6to4 and the like) cannot: those forms are followed for destinations alone. Everything else is public: a missing, opaque or unparsable origin,
/// another scheme (`file:`, `data:`, `blob:`), and any other host name, because the broker
/// does not know which address that page was really served from. Erring towards public only
/// ever refuses more.
#[must_use]
pub fn address_space_of_origin(origin: Option<&str>) -> AddressSpace {
    let Some(url) = origin.and_then(|origin| Url::parse(origin).ok()) else {
        return AddressSpace::Public;
    };
    if !matches!(url.scheme(), "http" | "https") {
        return AddressSpace::Public;
    }
    match url.host() {
        Some(Host::Ipv4(ip)) => address_space_of_ipv4(ip),
        Some(Host::Ipv6(ip)) => address_space_of_ipv6(ip, false),
        Some(Host::Domain(name)) => {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            if name == "localhost" || name.ends_with(".localhost") {
                AddressSpace::Loopback
            } else {
                AddressSpace::Public
            }
        }
        None => AddressSpace::Public,
    }
}

/// Whether `origin` is exactly what serializing an origin produces: `null`, or
/// `scheme://host[:port]` of an `http:` or `https:` URL in its canonical form (lower case, no
/// default port, no path, no credentials). Anything else must not be forwarded as an `Origin`
/// header.
#[must_use]
pub fn is_serialized_origin(origin: &str) -> bool {
    if origin == "null" {
        return true;
    }
    let Ok(url) = Url::parse(origin) else {
        return false;
    };
    matches!(url.scheme(), "http" | "https") && url.origin().ascii_serialization() == origin
}

#[cfg(test)]
mod tests {
    use super::*;

    fn space(ip: &str) -> AddressSpace {
        address_space_of_ip(ip.parse().expect("an IP address"))
    }

    #[test]
    fn ipv4_addresses_are_classified_by_range() {
        for ip in ["127.0.0.1", "127.255.255.254", "0.0.0.0", "0.1.2.3"] {
            assert_eq!(space(ip), AddressSpace::Loopback, "{ip}");
        }
        for ip in [
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.255",
            "169.254.1.1",
            "224.0.0.251",
            "239.255.255.250",
            "240.0.0.1",
            "255.255.255.255",
            "198.18.0.1",
            "192.0.0.8",
        ] {
            assert_eq!(space(ip), AddressSpace::Private, "{ip}");
        }
        for ip in ["1.1.1.1", "8.8.8.8", "172.15.255.255", "172.32.0.1", "100.63.255.255", "100.128.0.1", "192.167.1.1", "223.255.255.255"] {
            assert_eq!(space(ip), AddressSpace::Public, "{ip}");
        }
    }

    #[test]
    fn ipv6_addresses_are_classified_by_range_and_by_embedded_ipv4() {
        for ip in [
            "::1",
            "::",
            "::ffff:127.0.0.1",
            "::ffff:7f00:1",
            "::127.0.0.1",
            "64:ff9b::7f00:1",
            "2002:7f00:0001::1",
            "::ffff:0.0.0.0",
            // IPv4-translated (SIIT) 127.0.0.1.
            "::ffff:0:7f00:1",
            // Teredo with client 127.0.0.1 (inverted: 80ff:fffe), and with server 127.0.0.1.
            "2001:0:808:808::80ff:fffe",
            "2001:0:7f00:1::f7f7:f7f7",
        ] {
            assert_eq!(space(ip), AddressSpace::Loopback, "{ip}");
        }
        for ip in [
            "fc00::1",
            "fd12:3456:789a::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "::ffff:10.0.0.1",
            "::ffff:192.168.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::c0a8:0101",
            "64:ff9b:1::1",
            "2002:0a00:0001::1",
            "2002:c0a8:0101::",
            // IPv4-translated 10.0.0.1, and Teredo with client 192.168.1.1 (inverted).
            "::ffff:0:a00:1",
            "2001:0:808:808::3f57:fefe",
        ] {
            assert_eq!(space(ip), AddressSpace::Private, "{ip}");
        }
        for ip in [
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
            "2002:0808:0808::1",
            "::ffff:0:808:808",
            // Teredo with public server and client (8.8.8.8, inverted: f7f7:f7f7).
            "2001:0:808:808::f7f7:f7f7",
        ] {
            assert_eq!(space(ip), AddressSpace::Public, "{ip}");
        }
    }

    #[test]
    fn a_destination_is_reachable_only_when_it_is_not_more_private_than_the_initiator() {
        use AddressSpace::{Loopback, Private, Public};
        assert!(Public < Private && Private < Loopback);
        for (destination, initiator, reachable) in [
            (Public, Public, true),
            (Private, Public, false),
            (Loopback, Public, false),
            (Public, Private, true),
            (Private, Private, true),
            (Loopback, Private, false),
            (Public, Loopback, true),
            (Private, Loopback, true),
            (Loopback, Loopback, true),
        ] {
            assert_eq!(
                destination.is_reachable_from(initiator),
                reachable,
                "{destination:?} from {initiator:?}"
            );
        }
    }

    #[test]
    fn only_serialized_origins_are_accepted() {
        for origin in [
            "null",
            "https://example.com",
            "https://example.com:8443",
            "http://localhost:3000",
            "http://127.0.0.1",
            "http://[::1]:8080",
            "https://xn--bcher-kva.example",
        ] {
            assert!(is_serialized_origin(origin), "{origin}");
        }
        for origin in [
            "",
            "Null",
            "https://example.com/",
            "https://example.com/path",
            "https://example.com:443",
            "https://EXAMPLE.com",
            "https://user@example.com",
            "https://example.com?x",
            "https://example.com#x",
            "https://example.com\r\nx-injected: 1",
            "https://example.com https://other.example",
            "file://",
            "javascript:alert(1)",
            "wss://example.com",
            "example.com",
            " https://example.com",
        ] {
            assert!(!is_serialized_origin(origin), "{origin:?}");
        }
    }

    #[test]
    fn origins_are_public_unless_their_host_is_a_private_literal_or_localhost() {
        for origin in [
            "http://localhost",
            "https://localhost:8443",
            "http://app.localhost:3000",
            "http://LOCALHOST.",
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
        ] {
            assert_eq!(address_space_of_origin(Some(origin)), AddressSpace::Loopback, "{origin}");
        }
        for origin in ["http://192.168.1.10:8080", "https://10.0.0.2", "http://[fd00::1]"] {
            assert_eq!(address_space_of_origin(Some(origin)), AddressSpace::Private, "{origin}");
        }
        for origin in [
            // An address that only carries an IPv4 address never raises a page above public.
            "https://[::ffff:127.0.0.1]",
            "http://[::ffff:192.168.1.1]",
            "http://[64:ff9b::7f00:1]",
            "http://[2002:7f00:1::1]",
            "http://[::ffff:0:7f00:1]",
            "http://[2001:0:7f00:1::f7f7:f7f7]",
            "https://example.com",
            "https://localhost.example.com",
            "https://notlocalhost",
            "https://8.8.8.8",
            "file:///Users/someone/page.html",
            "data:text/html,hi",
            "blob:http://localhost/1234",
            "ftp://127.0.0.1",
            "null",
            "",
            "not a url",
        ] {
            assert_eq!(address_space_of_origin(Some(origin)), AddressSpace::Public, "{origin}");
        }
        assert_eq!(address_space_of_origin(None), AddressSpace::Public);
    }
}
