use crate::ModelError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Strictly validate and normalize an IPv4 or IPv6 address or CIDR entry.
/// Rejects out-of-range prefix lengths (`> 32` for IPv4, `> 128` for IPv6),
/// non-numeric/signed prefixes, and address-family mismatches.
pub fn parse_strict_cidr(raw: &str, ipv6: bool) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some((ip_part, prefix_part)) = s.split_once('/') {
        if prefix_part.is_empty() || !prefix_part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let prefix: u8 = prefix_part.parse().ok()?;
        if ipv6 {
            let ip: Ipv6Addr = ip_part.parse().ok()?;
            if prefix > 128 {
                return None;
            }
            Some(format!("{ip}/{prefix}"))
        } else {
            let ip: Ipv4Addr = ip_part.parse().ok()?;
            if prefix > 32 {
                return None;
            }
            Some(format!("{ip}/{prefix}"))
        }
    } else if ipv6 {
        let ip: Ipv6Addr = s.parse().ok()?;
        Some(ip.to_string())
    } else {
        let ip: Ipv4Addr = s.parse().ok()?;
        Some(ip.to_string())
    }
}

fn parse_port_strict(raw: &str) -> Result<u16, ModelError> {
    let p = raw.trim();
    if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ModelError::Invalid(format!("invalid DNS port '{raw}'")));
    }
    let port: u16 = p
        .parse()
        .map_err(|_| ModelError::Invalid(format!("invalid DNS port '{raw}'")))?;
    if port == 0 {
        return Err(ModelError::Invalid("DNS port must be 1..=65535".into()));
    }
    Ok(port)
}

fn is_valid_dns_host_token(host: &str) -> bool {
    if host.is_empty() || host.contains(char::is_whitespace) || host.contains('/') {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    host.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
}

/// Parse a DNS server endpoint into `(host, port)` safely for IPv4, bare IPv6,
/// bracketed IPv6 (`[2001:db8::53]:5353`), hash-port (`2001:db8::53#5353`), and hostnames.
pub fn parse_dns_host_port(raw: &str, default_port: u16) -> Result<(String, u16), ModelError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(ModelError::Invalid("DNS address is empty".into()));
    }
    if s.contains(char::is_whitespace) {
        return Err(ModelError::Invalid(format!(
            "DNS address '{raw}' contains whitespace"
        )));
    }

    // 1. Bare IPv4 or bare IPv6 (e.g. "2001:db8::53" or "8.8.8.8")
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok((ip.to_string(), default_port));
    }

    // 2. Bracketed IPv6: "[2001:db8::53]", "[2001:db8::53]:5353", "[2001:db8::53]#5353"
    if let Some(rest) = s.strip_prefix('[') {
        let Some((ip_part, tail)) = rest.split_once(']') else {
            return Err(ModelError::Invalid(format!(
                "unclosed '[' in IPv6 DNS address '{raw}'"
            )));
        };
        let ip: Ipv6Addr = ip_part.parse().map_err(|_| {
            ModelError::Invalid(format!("invalid bracketed IPv6 address in '{raw}'"))
        })?;
        if tail.is_empty() {
            return Ok((ip.to_string(), default_port));
        }
        if let Some(port_str) = tail.strip_prefix(':').or_else(|| tail.strip_prefix('#')) {
            let port = parse_port_strict(port_str)?;
            return Ok((ip.to_string(), port));
        }
        return Err(ModelError::Invalid(format!(
            "unexpected trailing characters in IPv6 DNS address '{raw}'"
        )));
    }

    // 3. Hash-separated port (dnsmasq / chinadns-ng syntax): "2001:db8::53#5353", "1.1.1.1#53"
    if let Some((host_part, port_part)) = s.rsplit_once('#') {
        let host = host_part.trim();
        let port = parse_port_strict(port_part)?;
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok((ip.to_string(), port));
        }
        if is_valid_dns_host_token(host) && !host.contains(':') {
            return Ok((host.to_string(), port));
        }
        return Err(ModelError::Invalid(format!(
            "invalid host '{host}' in DNS address '{raw}'"
        )));
    }

    // 4. Colon-separated port (IPv4 or hostname ONLY — multiple colons without brackets is ambiguous/invalid IPv6)
    let colon_count = s.bytes().filter(|&b| b == b':').count();
    if colon_count == 1 {
        let (host_part, port_part) = s.split_once(':').unwrap();
        let host = host_part.trim();
        let port = parse_port_strict(port_part)?;
        if is_valid_dns_host_token(host) {
            return Ok((host.to_string(), port));
        }
        return Err(ModelError::Invalid(format!(
            "invalid host '{host}' in DNS address '{raw}'"
        )));
    } else if colon_count > 1 {
        return Err(ModelError::Invalid(format!(
            "ambiguous or invalid IPv6 DNS address '{raw}'; use bare IPv6, [ipv6]:port, or ipv6#port"
        )));
    }

    // 5. Bare hostname
    if is_valid_dns_host_token(s) {
        return Ok((s.to_string(), default_port));
    }

    Err(ModelError::Invalid(format!("invalid DNS address '{raw}'")))
}

/// Format a DNS address as `host#port` for dnsmasq and chinadns-ng.
/// Safe for IPv4, IPv6 (`2001:db8::53#53`), and hostnames.
pub fn format_dns_hash(raw: &str, default_port: u16) -> Result<String, ModelError> {
    let (host, port) = parse_dns_host_port(raw, default_port)?;
    Ok(format!("{host}#{port}"))
}
