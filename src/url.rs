use std::fmt;
use std::net::{SocketAddr, ToSocketAddrs};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Ftp,
    Sftp,
}

#[derive(Debug, Clone)]
pub struct FtpUrl {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub pass: String,
    pub has_explicit_user: bool,
    pub has_explicit_pass: bool,
    pub path: String,
}

impl FtpUrl {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let (scheme, rest, default_port) = if let Some(r) = raw.strip_prefix("ftp://") {
            (Scheme::Ftp, r, 21u16)
        } else if let Some(r) = raw.strip_prefix("sftp://") {
            (Scheme::Sftp, r, 22u16)
        } else {
            return Err(format!("URL must start with ftp:// or sftp://: {raw}"));
        };

        let (authority, path_part) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };

        let (userinfo, hostport) = match authority.rfind('@') {
            Some(idx) => (Some(&authority[..idx]), &authority[idx + 1..]),
            None => (None, authority),
        };

        let (user, pass, has_explicit_user, has_explicit_pass) = match userinfo {
            Some(u) => match u.find(':') {
                Some(idx) => (
                    percent_decode(&u[..idx]),
                    percent_decode(&u[idx + 1..]),
                    true,
                    true,
                ),
                None => (percent_decode(u), String::new(), true, false),
            },
            None => match scheme {
                Scheme::Ftp => (
                    "anonymous".to_string(),
                    "rustftp@perf".to_string(),
                    false,
                    false,
                ),
                Scheme::Sftp => (String::new(), String::new(), false, false),
            },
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
                default_port
            };
            (h.to_string(), p)
        } else if let Some(idx) = hostport.rfind(':') {
            let h = &hostport[..idx];
            let p = hostport[idx + 1..]
                .parse::<u16>()
                .map_err(|_| format!("Invalid port in URL: {raw}"))?;
            (h.to_string(), p)
        } else {
            (hostport.to_string(), default_port)
        };

        if host.is_empty() {
            return Err(format!("Empty host in URL: {raw}"));
        }

        let path = percent_decode(path_part);
        Ok(Self {
            scheme,
            host,
            port,
            user,
            pass,
            has_explicit_user,
            has_explicit_pass,
            path,
        })
    }

    pub fn is_sftp(&self) -> bool {
        self.scheme == Scheme::Sftp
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
        let (proto, def_port) = match self.scheme {
            Scheme::Ftp => ("ftp", 21),
            Scheme::Sftp => ("sftp", 22),
        };
        if self.port == def_port {
            write!(f, "{proto}://{}{}", self.host, self.path)
        } else {
            write!(f, "{proto}://{}:{}{}", self.host, self.port, self.path)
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
        assert_eq!(u.scheme, Scheme::Ftp);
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

        let u3 = FtpUrl::parse("sftp://demo:password@test.rebex.net/pub/example/readme.txt").unwrap();
        assert_eq!(u3.scheme, Scheme::Sftp);
        assert_eq!(u3.port, 22);
        assert_eq!(u3.user, "demo");
        assert_eq!(u3.pass, "password");
        assert!(u3.has_explicit_pass);
        assert_eq!(u3.path, "/pub/example/readme.txt");

        let u4 = FtpUrl::parse("sftp://myhost:2222/var/data.tar").unwrap();
        assert_eq!(u4.scheme, Scheme::Sftp);
        assert_eq!(u4.port, 2222);
        assert!(!u4.has_explicit_user);
        assert!(!u4.has_explicit_pass);
    }
}
