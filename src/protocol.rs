use crate::sys;
use std::io::{self, BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

#[derive(Debug)]
pub enum FtpError {
    ConnectionLimit(String),
    NotFound(String),
    Protocol(String),
    Io(io::Error),
}

impl std::fmt::Display for FtpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FtpError::ConnectionLimit(s) => write!(f, "server connection limit: {s}"),
            FtpError::NotFound(s) => write!(f, "not found: {s}"),
            FtpError::Protocol(s) => write!(f, "protocol error: {s}"),
            FtpError::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl From<io::Error> for FtpError {
    fn from(e: io::Error) -> Self {
        FtpError::Io(e)
    }
}

#[derive(Debug, Clone)]
pub struct Reply {
    pub code: u16,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct ServerCaps {
    pub file_size: Option<u64>,
    pub supports_rest: bool,
    pub supports_epsv: bool,
    pub supports_pipeline: bool,
}

pub struct FtpControl {
    reader: BufReader<TcpStream>,
    peer_addr: SocketAddr,
    cmd_timeout: Duration,
    logged_in: bool,
    binary_mode: bool,
    use_epsv: bool,
    use_pipeline: bool,
}

impl FtpControl {
    pub fn connect(
        addr: SocketAddr,
        connect_timeout: Duration,
        cmd_timeout: Duration,
        use_epsv: bool,
        use_pipeline: bool,
    ) -> Result<Self, FtpError> {
        let stream = TcpStream::connect_timeout(&addr, connect_timeout)?;
        sys::tune_control_socket(&stream);
        stream.set_read_timeout(Some(cmd_timeout))?;
        stream.set_write_timeout(Some(cmd_timeout))?;

        let mut ctrl = Self {
            reader: BufReader::with_capacity(8192, stream),
            peer_addr: addr,
            cmd_timeout,
            logged_in: false,
            binary_mode: false,
            use_epsv,
            use_pipeline,
        };

        let greeting = ctrl.read_reply()?;
        if greeting.code == 421 {
            return Err(FtpError::ConnectionLimit(greeting.text));
        }
        if greeting.code != 220 {
            return Err(FtpError::Protocol(format!(
                "unexpected greeting {}: {}",
                greeting.code, greeting.text
            )));
        }
        Ok(ctrl)
    }

    pub fn read_reply(&mut self) -> Result<Reply, FtpError> {
        let mut first_line = String::new();
        loop {
            first_line.clear();
            let n = self.reader.read_line(&mut first_line)?;
            if n == 0 {
                return Err(FtpError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "control connection closed",
                )));
            }
            let trimmed = first_line.trim_end_matches(&['\r', '\n'][..]);
            if trimmed.len() >= 3 && trimmed.as_bytes()[0..3].iter().all(|b| b.is_ascii_digit()) {
                let code: u16 = trimmed[0..3].parse().unwrap_or(0);
                let mut text = trimmed.to_string();
                let is_multiline = trimmed.len() >= 4 && trimmed.as_bytes()[3] == b'-';
                if is_multiline {
                    let prefix = format!("{code:03} ");
                    let mut line = String::new();
                    loop {
                        line.clear();
                        let m = self.reader.read_line(&mut line)?;
                        if m == 0 {
                            return Err(FtpError::Io(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "control connection closed during multiline reply",
                            )));
                        }
                        let t = line.trim_end_matches(&['\r', '\n'][..]);
                        text.push('\n');
                        text.push_str(t);
                        if t.starts_with(&prefix) {
                            break;
                        }
                    }
                }
                return Ok(Reply { code, text });
            }
        }
    }

    fn write_raw(&mut self, data: &str) -> Result<(), FtpError> {
        self.reader.get_mut().write_all(data.as_bytes())?;
        Ok(())
    }

    pub fn command(&mut self, cmd: &str) -> Result<Reply, FtpError> {
        let mut buf = String::with_capacity(cmd.len() + 2);
        buf.push_str(cmd);
        buf.push_str("\r\n");
        self.write_raw(&buf)?;
        let reply = self.read_reply()?;
        if reply.code == 421 {
            return Err(FtpError::ConnectionLimit(reply.text));
        }
        Ok(reply)
    }

    /// Authenticate and switch to binary mode (`TYPE I`).
    /// When pipelining is enabled, sends USER + PASS + TYPE I in a single TCP segment.
    pub fn login_binary(&mut self, user: &str, pass: &str) -> Result<(), FtpError> {
        if self.logged_in && self.binary_mode {
            return Ok(());
        }
        if self.use_pipeline {
            let batch = format!("USER {user}\r\nPASS {pass}\r\nTYPE I\r\n");
            self.write_raw(&batch)?;

            let r_user = self.read_reply()?;
            if r_user.code == 421 {
                return Err(FtpError::ConnectionLimit(r_user.text));
            }
            match r_user.code {
                331 => {
                    let r_pass = self.read_reply()?;
                    if r_pass.code == 421 {
                        return Err(FtpError::ConnectionLimit(r_pass.text));
                    }
                    if r_pass.code != 230 && r_pass.code != 202 {
                        return Err(FtpError::Protocol(format!(
                            "login failed {}: {}",
                            r_pass.code, r_pass.text
                        )));
                    }
                }
                230 => {
                    // Server logged in without password; drain reply to PASS
                    let r_pass = self.read_reply()?;
                    if r_pass.code == 421 {
                        return Err(FtpError::ConnectionLimit(r_pass.text));
                    }
                }
                _ => {
                    return Err(FtpError::Protocol(format!(
                        "USER failed {}: {}",
                        r_user.code, r_user.text
                    )));
                }
            }
            let r_type = self.read_reply()?;
            if r_type.code == 421 {
                return Err(FtpError::ConnectionLimit(r_type.text));
            }
            if r_type.code != 200 {
                return Err(FtpError::Protocol(format!(
                    "TYPE I failed {}: {}",
                    r_type.code, r_type.text
                )));
            }
            self.logged_in = true;
            self.binary_mode = true;
            Ok(())
        } else {
            let r_user = self.command(&format!("USER {user}"))?;
            if r_user.code == 331 {
                let r_pass = self.command(&format!("PASS {pass}"))?;
                if r_pass.code != 230 && r_pass.code != 202 {
                    return Err(FtpError::Protocol(format!(
                        "PASS failed {}: {}",
                        r_pass.code, r_pass.text
                    )));
                }
            } else if r_user.code != 230 {
                return Err(FtpError::Protocol(format!(
                    "USER failed {}: {}",
                    r_user.code, r_user.text
                )));
            }
            let r_type = self.command("TYPE I")?;
            if r_type.code != 200 {
                return Err(FtpError::Protocol(format!(
                    "TYPE I failed {}: {}",
                    r_type.code, r_type.text
                )));
            }
            self.logged_in = true;
            self.binary_mode = true;
            Ok(())
        }
    }

    /// Fast pipelined login + binary + initial passive port in a SINGLE round trip!
    /// Returns the passive data SocketAddr ready to connect immediately.
    pub fn login_binary_and_passive(
        &mut self,
        user: &str,
        pass: &str,
    ) -> Result<SocketAddr, FtpError> {
        if !self.use_pipeline {
            self.login_binary(user, pass)?;
            return self.enter_passive();
        }
        let pasv_cmd = if self.use_epsv { "EPSV" } else { "PASV" };
        let batch = format!("USER {user}\r\nPASS {pass}\r\nTYPE I\r\n{pasv_cmd}\r\n");
        self.write_raw(&batch)?;

        let r_user = self.read_reply()?;
        if r_user.code == 421 {
            return Err(FtpError::ConnectionLimit(r_user.text));
        }
        match r_user.code {
            331 => {
                let r_pass = self.read_reply()?;
                if r_pass.code == 421 {
                    return Err(FtpError::ConnectionLimit(r_pass.text));
                }
                if r_pass.code != 230 && r_pass.code != 202 {
                    return Err(FtpError::Protocol(format!(
                        "PASS failed {}: {}",
                        r_pass.code, r_pass.text
                    )));
                }
            }
            230 => {
                let _ = self.read_reply()?;
            }
            _ => {
                return Err(FtpError::Protocol(format!(
                    "USER failed {}: {}",
                    r_user.code, r_user.text
                )));
            }
        }
        let r_type = self.read_reply()?;
        if r_type.code == 421 {
            return Err(FtpError::ConnectionLimit(r_type.text));
        }
        if r_type.code != 200 {
            return Err(FtpError::Protocol(format!(
                "TYPE I failed {}: {}",
                r_type.code, r_type.text
            )));
        }
        self.logged_in = true;
        self.binary_mode = true;

        let r_pasv = self.read_reply()?;
        if r_pasv.code == 421 {
            return Err(FtpError::ConnectionLimit(r_pasv.text));
        }
        if self.use_epsv && r_pasv.code == 229 {
            return parse_epsv(&r_pasv.text, self.peer_addr.ip());
        }
        if !self.use_epsv && r_pasv.code == 227 {
            return parse_pasv(&r_pasv.text, self.peer_addr.ip());
        }
        // Fallback if EPSV unsupported
        if self.use_epsv {
            self.use_epsv = false;
            return self.enter_passive();
        }
        Err(FtpError::Protocol(format!(
            "passive mode failed {}: {}",
            r_pasv.code, r_pasv.text
        )))
    }

    /// Probe server capabilities (`FEAT`, `SIZE`, `REST 0`) in minimal round trips.
    pub fn probe_file(&mut self, path: &str) -> Result<ServerCaps, FtpError> {
        // Pipeline FEAT + SIZE + REST 0 in a single round-trip when pipelining is enabled!
        let mut supports_epsv = true;
        let mut supports_rest = false;
        let mut file_size = None;

        if self.use_pipeline {
            let batch = format!("FEAT\r\nSIZE {path}\r\nREST 0\r\n");
            self.write_raw(&batch)?;

            let r_feat = self.read_reply()?;
            if r_feat.code == 421 {
                return Err(FtpError::ConnectionLimit(r_feat.text));
            }
            if r_feat.code == 211 {
                let upper = r_feat.text.to_ascii_uppercase();
                if upper.contains("REST STREAM") {
                    supports_rest = true;
                }
                if !upper.contains("EPSV") && upper.contains("PASV") {
                    supports_epsv = false;
                }
            }

            let r_size = self.read_reply()?;
            if r_size.code == 421 {
                return Err(FtpError::ConnectionLimit(r_size.text));
            }
            if r_size.code == 213 {
                file_size = r_size
                    .text
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse::<u64>().ok());
            } else if r_size.code == 550 {
                return Err(FtpError::NotFound(format!("{path}: {}", r_size.text)));
            }

            let r_rest = self.read_reply()?;
            if r_rest.code == 421 {
                return Err(FtpError::ConnectionLimit(r_rest.text));
            }
            if r_rest.code == 350 {
                supports_rest = true;
            }
        } else {
            if let Ok(r_feat) = self.command("FEAT") {
                if r_feat.code == 211 {
                    let upper = r_feat.text.to_ascii_uppercase();
                    if upper.contains("REST STREAM") {
                        supports_rest = true;
                    }
                }
            }
            let r_size = self.command(&format!("SIZE {path}"))?;
            if r_size.code == 213 {
                file_size = r_size
                    .text
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse::<u64>().ok());
            } else if r_size.code == 550 {
                return Err(FtpError::NotFound(format!("{path}: {}", r_size.text)));
            }
            if !supports_rest {
                if let Ok(r_rest) = self.command("REST 0") {
                    if r_rest.code == 350 {
                        supports_rest = true;
                    }
                }
            }
        }

        self.use_epsv = supports_epsv;
        Ok(ServerCaps {
            file_size,
            supports_rest,
            supports_epsv,
            supports_pipeline: self.use_pipeline,
        })
    }

    pub fn enter_passive(&mut self) -> Result<SocketAddr, FtpError> {
        if self.use_epsv {
            let r = self.command("EPSV")?;
            if r.code == 229 {
                return parse_epsv(&r.text, self.peer_addr.ip());
            }
            self.use_epsv = false;
        }
        let r = self.command("PASV")?;
        if r.code == 227 {
            return parse_pasv(&r.text, self.peer_addr.ip());
        }
        Err(FtpError::Protocol(format!(
            "PASV failed {}: {}",
            r.code, r.text
        )))
    }

    /// Start a RETR transfer using an ALREADY obtained passive data address.
    /// Pipelines `REST <offset>` + `RETR <path>` when `offset > 0` for minimum RTT!
    pub fn start_retr_with_data_addr(
        &mut self,
        data_addr: SocketAddr,
        path: &str,
        offset: u64,
        sock_buf_bytes: usize,
        connect_timeout: Duration,
        io_timeout: Duration,
    ) -> Result<TcpStream, FtpError> {
        // Connect data socket with SO_RCVBUF configured BEFORE TCP SYN (full RFC 7323 WScale!)
        let data_stream =
            sys::connect_data_socket(data_addr, connect_timeout, sock_buf_bytes, false)?;
        data_stream.set_read_timeout(Some(io_timeout))?;

        if offset > 0 {
            if self.use_pipeline {
                let batch = format!("REST {offset}\r\nRETR {path}\r\n");
                self.write_raw(&batch)?;
                let r_rest = self.read_reply()?;
                if r_rest.code == 421 {
                    return Err(FtpError::ConnectionLimit(r_rest.text));
                }
                if r_rest.code != 350 {
                    return Err(FtpError::Protocol(format!(
                        "REST {offset} failed {}: {}",
                        r_rest.code, r_rest.text
                    )));
                }
                let r_retr = self.read_reply()?;
                if r_retr.code == 421 {
                    return Err(FtpError::ConnectionLimit(r_retr.text));
                }
                if r_retr.code == 550 {
                    return Err(FtpError::NotFound(r_retr.text));
                }
                if r_retr.code != 150 && r_retr.code != 125 {
                    return Err(FtpError::Protocol(format!(
                        "RETR failed {}: {}",
                        r_retr.code, r_retr.text
                    )));
                }
            } else {
                let r_rest = self.command(&format!("REST {offset}"))?;
                if r_rest.code != 350 {
                    return Err(FtpError::Protocol(format!(
                        "REST {offset} failed {}: {}",
                        r_rest.code, r_rest.text
                    )));
                }
                let r_retr = self.command(&format!("RETR {path}"))?;
                if r_retr.code == 550 {
                    return Err(FtpError::NotFound(r_retr.text));
                }
                if r_retr.code != 150 && r_retr.code != 125 {
                    return Err(FtpError::Protocol(format!(
                        "RETR failed {}: {}",
                        r_retr.code, r_retr.text
                    )));
                }
            }
        } else {
            let r_retr = self.command(&format!("RETR {path}"))?;
            if r_retr.code == 550 {
                return Err(FtpError::NotFound(r_retr.text));
            }
            if r_retr.code != 150 && r_retr.code != 125 {
                return Err(FtpError::Protocol(format!(
                    "RETR failed {}: {}",
                    r_retr.code, r_retr.text
                )));
            }
        }

        Ok(data_stream)
    }

    /// Enter passive mode AND start RETR at `offset` in minimal RTTs (for reused connections).
    pub fn start_retr(
        &mut self,
        path: &str,
        offset: u64,
        sock_buf_bytes: usize,
        connect_timeout: Duration,
        io_timeout: Duration,
    ) -> Result<TcpStream, FtpError> {
        if self.use_pipeline && offset > 0 {
            // Pipeline EPSV/PASV + REST in ONE RTT!
            let pasv_cmd = if self.use_epsv { "EPSV" } else { "PASV" };
            let batch = format!("{pasv_cmd}\r\nREST {offset}\r\n");
            self.write_raw(&batch)?;

            let r_pasv = self.read_reply()?;
            if r_pasv.code == 421 {
                return Err(FtpError::ConnectionLimit(r_pasv.text));
            }
            let r_rest = self.read_reply()?;
            if r_rest.code == 421 {
                return Err(FtpError::ConnectionLimit(r_rest.text));
            }
            if r_rest.code != 350 {
                return Err(FtpError::Protocol(format!(
                    "REST {offset} failed {}: {}",
                    r_rest.code, r_rest.text
                )));
            }
            let data_addr = if self.use_epsv && r_pasv.code == 229 {
                parse_epsv(&r_pasv.text, self.peer_addr.ip())?
            } else if !self.use_epsv && r_pasv.code == 227 {
                parse_pasv(&r_pasv.text, self.peer_addr.ip())?
            } else {
                self.use_epsv = false;
                self.enter_passive()?
            };

            let data_stream =
                sys::connect_data_socket(data_addr, connect_timeout, sock_buf_bytes, false)?;
            data_stream.set_read_timeout(Some(io_timeout))?;

            let r_retr = self.command(&format!("RETR {path}"))?;
            if r_retr.code == 550 {
                return Err(FtpError::NotFound(r_retr.text));
            }
            if r_retr.code != 150 && r_retr.code != 125 {
                return Err(FtpError::Protocol(format!(
                    "RETR failed {}: {}",
                    r_retr.code, r_retr.text
                )));
            }
            return Ok(data_stream);
        }

        let data_addr = self.enter_passive()?;
        self.start_retr_with_data_addr(
            data_addr,
            path,
            offset,
            sock_buf_bytes,
            connect_timeout,
            io_timeout,
        )
    }

    /// Start a STOR upload transfer.
    pub fn start_stor(
        &mut self,
        path: &str,
        sock_buf_bytes: usize,
        connect_timeout: Duration,
        io_timeout: Duration,
    ) -> Result<TcpStream, FtpError> {
        let data_addr = self.enter_passive()?;
        let data_stream =
            sys::connect_data_socket(data_addr, connect_timeout, sock_buf_bytes, true)?;
        data_stream.set_write_timeout(Some(io_timeout))?;

        let r = self.command(&format!("STOR {path}"))?;
        if r.code != 150 && r.code != 125 {
            return Err(FtpError::Protocol(format!(
                "STOR failed {}: {}",
                r.code, r.text
            )));
        }
        Ok(data_stream)
    }

    /// List a remote directory via LIST.
    pub fn list(&mut self, path: &str, timeout: Duration) -> Result<String, FtpError> {
        let data_addr = self.enter_passive()?;
        let mut data_stream = TcpStream::connect_timeout(&data_addr, timeout)?;
        data_stream.set_read_timeout(Some(timeout))?;

        let cmd = if path.is_empty() || path == "/" {
            "LIST".to_string()
        } else {
            format!("LIST {path}")
        };
        let r = self.command(&cmd)?;
        if r.code != 150 && r.code != 125 {
            return Err(FtpError::Protocol(format!(
                "LIST failed {}: {}",
                r.code, r.text
            )));
        }
        let mut listing = String::new();
        use std::io::Read;
        data_stream.read_to_string(&mut listing)?;
        drop(data_stream);
        let _ = self.read_reply();
        Ok(listing)
    }

    /// Drain transfer completion reply (226 or 426) with a short timeout so we can
    /// reuse the warm control connection without blocking if a server stalls on abort.
    pub fn try_drain_transfer_reply(&mut self, wait: Duration) -> bool {
        let _ = self.reader.get_mut().set_read_timeout(Some(wait));
        let ok = match self.read_reply() {
            Ok(r) => matches!(r.code, 226 | 250 | 426 | 425 | 225),
            Err(_) => false,
        };
        let _ = self
            .reader
            .get_mut()
            .set_read_timeout(Some(self.cmd_timeout));
        ok
    }

    pub fn quit_best_effort(&mut self) {
        let _ = self
            .reader
            .get_mut()
            .set_write_timeout(Some(Duration::from_millis(200)));
        let _ = self.write_raw("QUIT\r\n");
    }
}

fn parse_epsv(text: &str, peer_ip: IpAddr) -> Result<SocketAddr, FtpError> {
    // Format: 229 Entering Extended Passive Mode (|||12345|)
    let start = text
        .find('(')
        .ok_or_else(|| FtpError::Protocol(format!("malformed EPSV reply: {text}")))?;
    let end = text[start + 1..]
        .find(')')
        .ok_or_else(|| FtpError::Protocol(format!("malformed EPSV reply: {text}")))?;
    let inside = &text[start + 1..start + 1 + end];
    let bytes = inside.as_bytes();
    if bytes.len() < 5 {
        return Err(FtpError::Protocol(format!("short EPSV payload: {text}")));
    }
    let delim = bytes[0] as char;
    let parts: Vec<&str> = inside.split(delim).collect();
    if parts.len() < 5 {
        return Err(FtpError::Protocol(format!("bad EPSV delimiters: {text}")));
    }
    let port: u16 = parts[3]
        .parse()
        .map_err(|_| FtpError::Protocol(format!("invalid EPSV port: {text}")))?;
    Ok(SocketAddr::new(peer_ip, port))
}

fn parse_pasv(text: &str, peer_ip: IpAddr) -> Result<SocketAddr, FtpError> {
    let start = text
        .find('(')
        .ok_or_else(|| FtpError::Protocol(format!("malformed PASV reply: {text}")))?;
    let end = text[start + 1..]
        .find(')')
        .ok_or_else(|| FtpError::Protocol(format!("malformed PASV reply: {text}")))?;
    let inside = &text[start + 1..start + 1 + end];
    let nums: Vec<u8> = inside
        .split(',')
        .map(|s| s.trim().parse::<u8>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| FtpError::Protocol(format!("invalid PASV numbers: {text}")))?;
    if nums.len() != 6 {
        return Err(FtpError::Protocol(format!("PASV expected 6 numbers: {text}")));
    }
    let port = ((nums[4] as u16) << 8) | (nums[5] as u16);
    let ip = Ipv4Addr::new(nums[0], nums[1], nums[2], nums[3]);
    // Guard against servers behind NAT advertising 0.0.0.0 or private RFC1918 IPs
    let final_ip = if ip.is_unspecified() || (ip.is_private() && !is_local_ip(peer_ip)) {
        peer_ip
    } else {
        IpAddr::V4(ip)
    };
    Ok(SocketAddr::new(final_ip, port))
}

fn is_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_epsv_and_pasv() {
        let peer: IpAddr = "145.220.21.40".parse().unwrap();
        let addr = parse_epsv("229 Entering Extended Passive Mode (|||54321|)", peer).unwrap();
        assert_eq!(addr, SocketAddr::new(peer, 54321));

        let addr2 =
            parse_pasv("227 Entering Passive Mode (145,220,21,40,195,44)", peer).unwrap();
        assert_eq!(addr2, SocketAddr::new(peer, 195 * 256 + 44));

        // Private NAT IP falls back to peer_ip
        let addr3 = parse_pasv("227 Entering Passive Mode (10,0,0,5,10,20)", peer).unwrap();
        assert_eq!(addr3, SocketAddr::new(peer, 10 * 256 + 20));
    }
}
