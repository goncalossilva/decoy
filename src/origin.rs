use hudsucker::{
    hyper::{Uri, http::uri::Authority},
    rustls::pki_types::ServerName,
};
use std::{fmt, net::Ipv6Addr};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Origin {
    pub host: String,
    port: u16,
}

impl Origin {
    pub fn from_uri(raw: &str) -> Option<Self> {
        let uri: Uri = raw.parse().ok()?;
        if uri.scheme_str() != Some("https") {
            return None;
        }
        // Root-dot DNS names may tunnel, but are never aliases for login origins.
        Self::from_authority(uri.authority()?).filter(|o| !o.host.ends_with('.'))
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Self::from_authority(&raw.parse().ok()?)
    }

    pub fn from_authority(authority: &Authority) -> Option<Self> {
        let raw = authority.as_str();
        if raw.contains('@') {
            return None;
        }
        let host = authority.host();
        // Authority::port() returns None for both absent and invalid ports.
        let port = match raw.strip_prefix(host)? {
            "" => 443,
            suffix => {
                let digits = suffix.strip_prefix(':')?;
                if !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                digits.parse().ok()?
            }
        };
        if port == 0 {
            return None;
        }
        let host = if let Some(ip) = host.strip_prefix('[') {
            format!("[{}]", ip.strip_suffix(']')?.parse::<Ipv6Addr>().ok()?)
        } else {
            ServerName::try_from(host).ok()?;
            if host.strip_suffix('.').unwrap_or(host).len() > 253 || host.contains('_') {
                return None;
            }
            host.to_ascii_lowercase()
        };
        Some(Self { host, port })
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_origin_only() {
        let site = Origin::from_uri("https://Site.example:443/a?b=c#login");
        assert!(site.is_some());
        assert_eq!(site, Origin::parse("site.example"));
        for host in ["site.example:8443", "sub.site.example", "site.example.:443"] {
            let other = Origin::parse(host);
            assert!(other.is_some(), "{host}");
            assert_ne!(site, other);
        }
        assert_eq!(
            Origin::from_uri("https://[::1]/"),
            Origin::parse("[::1]:443")
        );
        for bad in [
            "https://site.example.",
            "https://host.123",
            "https://site_name.example",
            "http://site.example",
            "site.example",
            "https://a@site.example",
            "https://*.example",
            "https://site.example:",
            "https://site.example:65536",
            "https://site.example:no",
        ] {
            assert!(Origin::from_uri(bad).is_none());
        }
    }
}
