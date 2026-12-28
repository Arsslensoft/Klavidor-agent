//! SSRF IP policy (`forbidden_ip`) and opt-in `pinnedLocal` homelab IP/pin checks
//! matching `amethystora-net-proxy` and `kemlock-notify/src/push/unifiedpush.rs`
//! (`docs/agent-access.md` §7.3 rule 5).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::PolicyError;

/// Opt-in homelab / self-hosted LAN service policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedLocalPolicy {
    pub host: String,
    pub port: u16,
    pub allowed_cidrs: Vec<String>,
    /// Explicitly tagged pins: `"spki-sha256:<b64u>"` (default) or `"cert-sha256:<b64u>"`.
    pub tls_pins: Vec<String>,
    #[serde(default)]
    pub require_home_zone: bool,
}

/// Returns `true` if `ip` is forbidden for normal public-internet agent traffic (SSRF guard).
pub fn forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => forbidden_v4(v4),
        IpAddr::V6(v6) => forbidden_v6(v6),
    }
}

fn forbidden_v4(a: Ipv4Addr) -> bool {
    let o = a.octets();
    a.is_private()
        || a.is_loopback()
        || a.is_link_local()
        || a.is_unspecified()
        || a.is_broadcast()
        || a.is_multicast()
        || a.is_documentation()
        || o[0] == 0 // 0.0.0.0/8 ("this host" -> connects to localhost on Linux!)
        || (o[0] == 100 && (64..128).contains(&o[1])) // CGNAT / Tailscale
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // benchmarking
        || o[0] >= 240
}

fn forbidden_v6(a: Ipv6Addr) -> bool {
    let s = a.segments();
    let o = a.octets();
    let embedded = |b: [u8; 4]| forbidden_v4(Ipv4Addr::from(b));
    a.is_loopback()
        || a.is_unspecified()
        || a.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00 // ULA fc00::/7 (includes AWS IPv6 IMDS fd00:ec2::/32)
        || (s[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
        || (s[0] & 0xffc0) == 0xfec0 // deprecated site-local
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
        || (s[0] == 0x2001 && s[1] == 0x0000) // Teredo 2001::/32
        // ::ffff:a.b.c.d (IPv4-mapped) and ::a.b.c.d (IPv4-compatible)
        || (s[..5] == [0; 5] && (s[5] == 0xffff || s[5] == 0) && embedded([o[12], o[13], o[14], o[15]]))
        // SIIT ::ffff:0:a.b.c.d
        || (s[..4] == [0; 4] && s[4] == 0xffff && s[5] == 0 && embedded([o[12], o[13], o[14], o[15]]))
        // NAT64 64:ff9b::/96 and 64:ff9b:1::/48
        || (s[0] == 0x0064 && s[1] == 0xff9b && (s[2] == 0 || s[2] == 1))
        // 6to4 2002::/16
        || (s[0] == 0x2002 && embedded([o[2], o[3], o[4], o[5]]))
}

/// Returns `true` if `ip` is UNCONDITIONALLY forbidden even under opt-in `pinnedLocal`:
/// `0.0.0.0/8`, `::/128`, loopback, link-local, multicast, broadcast, AWS IMDS (`169.254.169.254`,
/// `fd00:ec2::/32`), and all IPv6 transition/embedding schemes.
pub fn unconditionally_forbidden_even_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            a.is_loopback()
                || a.is_unspecified()
                || a.is_link_local()
                || a.is_broadcast()
                || a.is_multicast()
                || o[0] == 0
                || o[0] >= 240
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || (s[0] & 0xffc0) == 0xfe80 // link-local
                || (s[0] == 0xfd00 && s[1] == 0x0ec2) // AWS IPv6 IMDS fd00:ec2::/32
                || (s[..5] == [0; 5] && (s[5] == 0xffff || s[5] == 0)) // IPv4-mapped/compat
                || (s[..4] == [0; 4] && s[4] == 0xffff && s[5] == 0) // SIIT
                || (s[0] == 0x0064 && s[1] == 0xff9b) // NAT64
                || s[0] == 0x2002 // 6to4
                || (s[0] == 0x2001 && s[1] == 0x0000) // Teredo
        }
    }
}

/// Validates a resolved IP address against either default public-only mode or opt-in `pinnedLocal`.
pub fn check_resolved_ip(
    ip: IpAddr,
    pinned_local: Option<&PinnedLocalPolicy>,
) -> Result<(), PolicyError> {
    match pinned_local {
        None => {
            if forbidden_ip(ip) {
                return Err(PolicyError::ForbiddenIp(ip.to_string()));
            }
            Ok(())
        }
        Some(local) => {
            if local.require_home_zone {
                return Err(PolicyError::PinnedLocal(
                    "require_home_zone is not implemented by this runner (failing closed)",
                ));
            }
            if unconditionally_forbidden_even_local(ip) {
                return Err(PolicyError::ForbiddenIp(ip.to_string()));
            }
            if local.tls_pins.is_empty() {
                return Err(PolicyError::PinnedLocal("pinnedLocal requires at least one TLS pin"));
            }
            for pin in &local.tls_pins {
                validate_tls_pin_format(pin)?;
            }
            let matched = local.allowed_cidrs.iter().any(|cidr| {
                cidr.parse::<IpNet>()
                    .map(|net| net.contains(&ip))
                    .unwrap_or(false)
            });
            if !matched {
                return Err(PolicyError::ForbiddenIp(ip.to_string()));
            }
            Ok(())
        }
    }
}

/// Validates that a hostname string contains no IPv6 zone ID (`%eth0`) or control/whitespace chars.
pub fn validate_host_ascii(host: &str) -> Result<(), PolicyError> {
    if host.is_empty()
        || host.len() > 253
        || !host.is_ascii()
        || host.contains('%')
        || host.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(PolicyError::HostNotAllowed(host.to_owned()));
    }
    Ok(())
}

/// Validates tagged TLS pin format: `"spki-sha256:<b64u>"` or `"cert-sha256:<b64u>"`.
pub fn validate_tls_pin_format(pin: &str) -> Result<(), PolicyError> {
    let rest = pin
        .strip_prefix("spki-sha256:")
        .or_else(|| pin.strip_prefix("cert-sha256:"))
        .ok_or(PolicyError::PinnedLocal(
            "TLS pin must start with 'spki-sha256:' or 'cert-sha256:'",
        ))?;
    if rest.len() != 43
        || !rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(PolicyError::PinnedLocal("TLS pin must be 43-char unpadded base64url SHA-256"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_mode_blocks_ssrf_and_transition_ipv6() {
        assert!(check_resolved_ip("1.1.1.1".parse().expect("ip"), None).is_ok());
        for bad in [
            "127.0.0.1",
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "169.254.169.254",
            "192.168.1.5",
            "100.64.0.1",
            "::1",
            "::",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "fd00:ec2::254",
            "64:ff9b::127.0.0.1",
            "2002:7f00:0001::1",
            "2001::1",
        ] {
            assert!(
                check_resolved_ip(bad.parse().expect("ip"), None).is_err(),
                "{bad} must be forbidden"
            );
        }
    }

    #[test]
    fn pinned_local_allows_explicit_lan_and_still_blocks_imds_and_loopback() {
        let local = PinnedLocalPolicy {
            host: "homeassistant.lan".into(),
            port: 8123,
            allowed_cidrs: vec!["192.168.10.50/32".into(), "0.0.0.0/0".into(), "::/0".into()],
            tls_pins: vec!["spki-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()],
            require_home_zone: false,
        };
        assert!(check_resolved_ip("192.168.10.50".parse().expect("ip"), Some(&local)).is_ok());
        // Even with broad CIDR, loopback, 0.0.0.0/8, IMDS, and transition IPv6 remain blocked!
        for always_bad in [
            "127.0.0.1",
            "0.0.0.1",
            "169.254.169.254",
            "::1",
            "fd00:ec2::254",
            "::ffff:192.168.10.50",
            "fe80::1",
        ] {
            assert!(
                check_resolved_ip(always_bad.parse().expect("ip"), Some(&local)).is_err(),
                "{always_bad} must stay forbidden even under pinnedLocal"
            );
        }

        // KA-L01: require_home_zone must fail closed until home-zone verification is implemented.
        let mut home_zone_local = local;
        home_zone_local.require_home_zone = true;
        assert!(
            check_resolved_ip(
                "192.168.10.50".parse().expect("ip"),
                Some(&home_zone_local)
            )
            .is_err()
        );
    }
}
