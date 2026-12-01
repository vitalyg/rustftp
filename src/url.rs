use std::fmt;
use std::net::{SocketAddr, ToSocketAddrs};

#[derive(Debug, Clone)]
pub struct FtpUrl {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub pass: String,
    pub path: String,
}

impl FtpUrl {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let rest = raw
            .strip_prefix("ftp://")
            .ok_or_else(|| format!("URL must start with ftp://: {raw}"))?;

        let (authority, path_part) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };

        let (userinfo, hostport) = match authority.rfind('@') {
            Some(idx) => (Some(&authority[..idx]), &authority[idx + 1..]),
            None => (None, authority),
        };

        let (user, pass) = match userinfo {
            Some(u) => match u.find(':') {
                Some(idx) => (percent_decode(&u[..idx]), percent_decode(&u[idx + 1..])),
                None => (percent_decode(u), String::new()),
            },
            None => ("anonymous".to_string(), "rustftp@perf".to_string()),
        };

        let (host, port) = if hostport.starts_with('[') {
            let end = hostport
                .find(']')
                .ok_or_else(|| format!("Invalid IPv6 host in URL: {raw}"))?;
            let h = &hostport[1..end];
            let p = if let Some(pstr) = hostport[end + 1..].strip_prefix(':') {
                pstr.parse::<u16>()
                    .map_err(|_| format!("Invalid port in URL: {raw}"))?
            } else {
                21
            };
            (h.to_string(), p)
        } else if let Some(idx) = hostport.rfind(':') {
            let h = &hostport[..idx];
            let p = hostport[idx + 1..]
                .parse::<u16>()
                .map_err(|_| format!("Invalid port in URL: {raw}"))?;
            (h.to_string(), p)
        } else {
            (hostport.to_string(), 21)
        };

        if host.is_empty() {
            return Err(format!("Empty host in URL: {raw}"));
        }

        let path = percent_decode(path_part);
        Ok(Self {
            host,
            port,
            user,
            pass,
            path,
        })
    }

    pub fn filename(&self) -> String {
        self.path
            .rsplit('/')
            .find(|s| !s.is_empty())
            .unwrap_or("index.ftp")
            .to_string()
    }

    /// Resolve DNS once and return candidate SocketAddrs (IPv4 preferred unless only IPv6,
    /// since IPv4 avoids broken IPv6 NAT/PASV paths while EPSV works seamlessly on both).
    pub fn resolve(&self) -> Result<Vec<SocketAddr>, String> {
        let mut addrs: Vec<SocketAddr> = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|e| format!("DNS resolution failed for {}:{}: {e}", self.host, self.port))?
            .collect();
        if addrs.is_empty() {
            return Err(format!("No addresses resolved for {}", self.host));
        }
        // Sort IPv4 first for maximum compatibility with FTP PASV/EPSV firewalls
        addrs.sort_by_key(|a| if a.is_ipv4() { 0 } else { 1 });
        Ok(addrs)
    }
}

impl fmt::Display for FtpUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.port == 21 {
            write!(f, "ftp://{}{}", self.host, self.path)
        } else {
            write!(f, "ftp://{}:{}{}", self.host, self.port, self.path)
        }
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_standard_urls() {
        let u = FtpUrl::parse("ftp://ftp.nluug.nl/pub/test%20file.iso").unwrap();
        assert_eq!(u.host, "ftp.nluug.nl");
        assert_eq!(u.port, 21);
        assert_eq!(u.user, "anonymous");
        assert_eq!(u.path, "/pub/test file.iso");
        assert_eq!(u.filename(), "test file.iso");

        let u2 = FtpUrl::parse("ftp://alice:secret@127.0.0.1:2121/dir/a.bin").unwrap();
        assert_eq!(u2.user, "alice");
        assert_eq!(u2.pass, "secret");
        assert_eq!(u2.host, "127.0.0.1");
        assert_eq!(u2.port, 2121);
        assert_eq!(u2.path, "/dir/a.bin");
    }
}
