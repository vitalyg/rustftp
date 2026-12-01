use crate::sys::{self, AlignedBuf};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default)]
pub struct WanSimConfig {
    /// Simulated one-way latency applied to control replies (ms).
    pub rtt_ms: u64,
    /// Per-connection rate limit in bytes/sec (0 = unlimited).
    pub per_conn_bps: u64,
    /// Every N-th connection (e.g. conn #2) is degraded to `straggler_bps`.
    pub straggler_bps: u64,
    /// Optional per-IP concurrent connection cap (0 = unlimited).
    pub max_conns: usize,
}

/// Ultra-fast multi-threaded Rust FTP benchmark server.
/// Supports real files from `root` PLUS synthetic deterministic in-memory files
/// (zero-copy pattern streaming at multi-GB/s) for pure engine benchmarking vs lftp!
pub struct BenchFtpServer {
    root: PathBuf,
    mem_files: HashMap<String, u64>,
    mem_pattern: Arc<Vec<u8>>,
    wan_sim: WanSimConfig,
    active_conns: AtomicUsize,
    conn_seq: AtomicUsize,
}

impl BenchFtpServer {
    pub fn new(root: PathBuf, mem_files: HashMap<String, u64>) -> Self {
        Self::with_wan_sim(root, mem_files, WanSimConfig::default())
    }

    pub fn with_wan_sim(
        root: PathBuf,
        mem_files: HashMap<String, u64>,
        wan_sim: WanSimConfig,
    ) -> Self {
        // 4 MiB deterministic non-zero pseudo-random pattern block for bit-exact verification
        let mut pattern = vec![0u8; 4 * 1024 * 1024];
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        for chunk in pattern.chunks_exact_mut(8) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            chunk.copy_from_slice(&x.to_le_bytes());
        }
        Self {
            root,
            mem_files,
            mem_pattern: Arc::new(pattern),
            wan_sim,
            active_conns: AtomicUsize::new(0),
            conn_seq: AtomicUsize::new(0),
        }
    }

    pub fn run(self, bind_addr: SocketAddr) -> io::Result<()> {
        let listener = TcpListener::bind(bind_addr)?;
        let actual_addr = listener.local_addr()?;
        eprintln!(
            "[rustftp serve] listening on ftp://{} (root: {})",
            actual_addr,
            self.root.display()
        );
        for (name, sz) in &self.mem_files {
            eprintln!(
                "[rustftp serve] virtual file: ftp://{}/{} ({:.1} MB)",
                actual_addr,
                name,
                *sz as f64 / 1e6
            );
        }

        let shared = Arc::new(self);
        for incoming in listener.incoming() {
            match incoming {
                Ok(stream) => {
                    let srv = shared.clone();
                    thread::spawn(move || {
                        let _ = handle_client(stream, srv);
                    });
                }
                Err(_) => continue,
            }
        }
        Ok(())
    }

    pub fn spawn_background(self, bind_addr: SocketAddr) -> io::Result<SocketAddr> {
        let listener = TcpListener::bind(bind_addr)?;
        let actual_addr = listener.local_addr()?;
        let shared = Arc::new(self);
        thread::spawn(move || {
            for incoming in listener.incoming() {
                match incoming {
                    Ok(stream) => {
                        let srv = shared.clone();
                        thread::spawn(move || {
                            let _ = handle_client(stream, srv);
                        });
                    }
                    Err(_) => continue,
                }
            }
        });
        Ok(actual_addr)
    }
}

struct ConnGuard<'a>(&'a AtomicUsize);
impl Drop for ConnGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn handle_client(stream: TcpStream, srv: Arc<BenchFtpServer>) -> io::Result<()> {
    sys::tune_control_socket(&stream);
    stream.set_read_timeout(Some(Duration::from_secs(60)))?;
    let local_ip = stream.local_addr()?.ip();
    let mut writer = stream.try_clone()?;

    // Enforce optional per-IP connection cap (simulates public mirrors like osuosl / jaist)
    let cur = srv.active_conns.fetch_add(1, Ordering::AcqRel) + 1;
    let _guard = ConnGuard(&srv.active_conns);
    if srv.wan_sim.max_conns > 0 && cur > srv.wan_sim.max_conns {
        if srv.wan_sim.rtt_ms > 0 {
            thread::sleep(Duration::from_millis(srv.wan_sim.rtt_ms));
        }
        let _ = writer.write_all(b"421 There are too many connections from your internet address.\r\n");
        return Ok(());
    }

    let conn_id = srv.conn_seq.fetch_add(1, Ordering::Relaxed);
    let mut reader = BufReader::with_capacity(8192, stream);

    if srv.wan_sim.rtt_ms > 0 {
        thread::sleep(Duration::from_millis(srv.wan_sim.rtt_ms));
    }
    writer.write_all(b"220 rustftp high-performance benchmark server ready.\r\n")?;

    let mut rest_offset: u64 = 0;
    let mut data_listener: Option<TcpListener> = None;
    let mut cwd = String::from("/");
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            continue;
        }
        // Simulate network RTT only when kernel buffer had no further pipelined commands!
        // If commands were pipelined in the same TCP segment, reader.buffer() is non-empty!
        if srv.wan_sim.rtt_ms > 0 && reader.buffer().is_empty() {
            thread::sleep(Duration::from_millis(srv.wan_sim.rtt_ms));
        }
        let (cmd_raw, arg) = match trimmed.find(' ') {
            Some(idx) => (&trimmed[..idx], trimmed[idx + 1..].trim()),
            None => (trimmed, ""),
        };
        let cmd = cmd_raw.to_ascii_uppercase();

        match cmd.as_str() {
            "USER" => {
                writer.write_all(b"331 Anonymous login ok.\r\n")?;
            }
            "PASS" => {
                writer.write_all(b"230 Login successful.\r\n")?;
            }
            "SYST" => {
                writer.write_all(b"215 UNIX Type: L8\r\n")?;
            }
            "FEAT" => {
                writer.write_all(
                    b"211-Features:\r\n EPSV\r\n PASV\r\n REST STREAM\r\n SIZE\r\n TVFS\r\n211 End\r\n",
                )?;
            }
            "OPTS" => {
                writer.write_all(b"200 OK\r\n")?;
            }
            "TYPE" => {
                writer.write_all(b"200 Switching to Binary mode.\r\n")?;
            }
            "PWD" | "XPWD" => {
                write!(writer, "257 \"{cwd}\" is current directory.\r\n")?;
            }
            "CWD" => {
                if arg == "/" || arg.is_empty() {
                    cwd = "/".to_string();
                } else if arg.starts_with('/') {
                    cwd = arg.to_string();
                } else if cwd.ends_with('/') {
                    cwd.push_str(arg);
                } else {
                    cwd.push('/');
                    cwd.push_str(arg);
                }
                writer.write_all(b"250 Directory successfully changed.\r\n")?;
            }
            "NOOP" => {
                writer.write_all(b"200 NOOP ok.\r\n")?;
            }
            "ABOR" => {
                writer.write_all(b"226 ABOR ok.\r\n")?;
            }
            "REST" => {
                if let Ok(off) = arg.parse::<u64>() {
                    rest_offset = off;
                    write!(writer, "350 Restart position accepted ({off}).\r\n")?;
                } else {
                    writer.write_all(b"501 Invalid REST offset.\r\n")?;
                }
            }
            "EPSV" => {
                let dl = TcpListener::bind(SocketAddr::new(local_ip, 0))?;
                let port = dl.local_addr()?.port();
                data_listener = Some(dl);
                write!(writer, "229 Entering Extended Passive Mode (|||{port}|)\r\n")?;
            }
            "PASV" => {
                let bind_ip = match local_ip {
                    IpAddr::V4(v4) => v4,
                    IpAddr::V6(_) => Ipv4Addr::LOCALHOST,
                };
                let dl = TcpListener::bind(SocketAddr::new(IpAddr::V4(bind_ip), 0))?;
                let port = dl.local_addr()?.port();
                data_listener = Some(dl);
                let o = bind_ip.octets();
                write!(
                    writer,
                    "227 Entering Passive Mode ({},{},{},{},{},{})\r\n",
                    o[0],
                    o[1],
                    o[2],
                    o[3],
                    port >> 8,
                    port & 0xff
                )?;
            }
            "SIZE" => {
                let name = normalize_rel(&cwd, arg);
                if let Some(&sz) = srv.mem_files.get(&name) {
                    write!(writer, "213 {sz}\r\n")?;
                } else if let Some(p) = safe_join(&srv.root, &name) {
                    if let Ok(meta) = fs::metadata(&p) {
                        write!(writer, "213 {}\r\n", meta.len())?;
                    } else {
                        writer.write_all(b"550 File not found.\r\n")?;
                    }
                } else {
                    writer.write_all(b"550 File not found.\r\n")?;
                }
            }
            "RETR" => {
                let name = normalize_rel(&cwd, arg);
                let offset = rest_offset;
                rest_offset = 0;

                let Some(dl) = data_listener.take() else {
                    writer.write_all(b"425 Use EPSV or PASV first.\r\n")?;
                    continue;
                };

                if let Some(&total_sz) = srv.mem_files.get(&name) {
                    writer.write_all(b"150 Opening BINARY mode data connection.\r\n")?;
                    let (mut ds, _) = dl.accept()?;
                    if srv.wan_sim.per_conn_bps == 0 {
                        sys::tune_data_socket(&ds, 4 * 1024 * 1024, true);
                    }
                    let pat = &srv.mem_pattern;
                    let plen = pat.len() as u64;
                    let mut pos = offset.min(total_sz);
                    let mut aborted = false;
                    // Deterministic rate shaping for WAN simulation (conn #2 is a 10x slower straggler!)
                    let rate_bps = if srv.wan_sim.straggler_bps > 0 && conn_id == 2 {
                        srv.wan_sim.straggler_bps
                    } else {
                        srv.wan_sim.per_conn_bps
                    };
                    let step_cap = if rate_bps > 0 { 64 * 1024 } else { pat.len() };
                    let t_stream = Instant::now();
                    let mut sent_this = 0u64;
                    while pos < total_sz {
                        let pat_off = (pos % plen) as usize;
                        let chunk = ((total_sz - pos) as usize)
                            .min(pat.len() - pat_off)
                            .min(step_cap);
                        if ds.write_all(&pat[pat_off..pat_off + chunk]).is_err() {
                            aborted = true;
                            break;
                        }
                        pos += chunk as u64;
                        sent_this += chunk as u64;
                        if rate_bps > 0 {
                            let target_secs = sent_this as f64 / rate_bps as f64;
                            let elapsed_secs = t_stream.elapsed().as_secs_f64();
                            if target_secs > elapsed_secs {
                                thread::sleep(Duration::from_secs_f64(target_secs - elapsed_secs));
                            }
                        }
                    }
                    drop(ds);
                    if aborted {
                        writer.write_all(b"426 Connection closed; transfer aborted.\r\n")?;
                    } else {
                        writer.write_all(b"226 Transfer complete.\r\n")?;
                    }
                } else if let Some(p) = safe_join(&srv.root, &name) {
                    match File::open(&p) {
                        Ok(f) => {
                            let total_sz = f.metadata()?.len();
                            writer.write_all(b"150 Opening BINARY mode data connection.\r\n")?;
                            let (mut ds, _) = dl.accept()?;
                            sys::tune_data_socket(&ds, 4 * 1024 * 1024, true);
                            let mut buf = AlignedBuf::new(1024 * 1024);
                            let mut pos = offset.min(total_sz);
                            let mut aborted = false;
                            while pos < total_sz {
                                let want = ((total_sz - pos) as usize).min(buf.len());
                                let got = f.read_at(&mut buf[..want], pos)?;
                                if got == 0 {
                                    break;
                                }
                                if ds.write_all(&buf[..got]).is_err() {
                                    aborted = true;
                                    break;
                                }
                                pos += got as u64;
                            }
                            drop(ds);
                            if aborted {
                                writer.write_all(b"426 Connection closed; transfer aborted.\r\n")?;
                            } else {
                                writer.write_all(b"226 Transfer complete.\r\n")?;
                            }
                        }
                        Err(_) => {
                            writer.write_all(b"550 File not found.\r\n")?;
                        }
                    }
                } else {
                    writer.write_all(b"550 File not found.\r\n")?;
                }
            }
            "LIST" => {
                let Some(dl) = data_listener.take() else {
                    writer.write_all(b"425 Use EPSV or PASV first.\r\n")?;
                    continue;
                };
                writer.write_all(b"150 Here comes the directory listing.\r\n")?;
                let (mut ds, _) = dl.accept()?;
                for (name, sz) in &srv.mem_files {
                    let _ = write!(
                        ds,
                        "-rw-r--r-- 1 ftp ftp {:12} Jan 01 00:00 {}\r\n",
                        sz, name
                    );
                }
                if let Ok(entries) = fs::read_dir(&srv.root) {
                    for e in entries.flatten() {
                        if let Ok(meta) = e.metadata() {
                            let kind = if meta.is_dir() { 'd' } else { '-' };
                            let _ = write!(
                                ds,
                                "{kind}rw-r--r-- 1 ftp ftp {:12} Jan 01 00:00 {}\r\n",
                                meta.len(),
                                e.file_name().to_string_lossy()
                            );
                        }
                    }
                }
                drop(ds);
                writer.write_all(b"226 Directory send OK.\r\n")?;
            }
            "STOR" => {
                let name = normalize_rel(&cwd, arg);
                let Some(dl) = data_listener.take() else {
                    writer.write_all(b"425 Use EPSV or PASV first.\r\n")?;
                    continue;
                };
                if let Some(p) = safe_join(&srv.root, &name) {
                    match File::create(&p) {
                        Ok(mut f) => {
                            writer.write_all(b"150 Ok to send data.\r\n")?;
                            let (mut ds, _) = dl.accept()?;
                            sys::tune_data_socket(&ds, 4 * 1024 * 1024, false);
                            let mut buf = AlignedBuf::new(1024 * 1024);
                            loop {
                                let m = ds.read(&mut buf)?;
                                if m == 0 {
                                    break;
                                }
                                f.write_all(&buf[..m])?;
                            }
                            drop(ds);
                            writer.write_all(b"226 Transfer complete.\r\n")?;
                        }
                        Err(_) => writer.write_all(b"553 Could not create file.\r\n")?,
                    }
                } else {
                    writer.write_all(b"553 Invalid path.\r\n")?;
                }
            }
            "QUIT" => {
                writer.write_all(b"221 Goodbye.\r\n")?;
                break;
            }
            _ => {
                writer.write_all(b"502 Command not implemented.\r\n")?;
            }
        }
    }

    Ok(())
}

fn normalize_rel(cwd: &str, arg: &str) -> String {
    let raw = if arg.starts_with('/') {
        arg.to_string()
    } else if cwd == "/" {
        arg.to_string()
    } else {
        format!("{}/{}", cwd.trim_end_matches('/'), arg)
    };
    raw.trim_start_matches('/').to_string()
}

fn safe_join(root: &Path, rel: &str) -> Option<PathBuf> {
    if rel.contains("..") {
        return None;
    }
    Some(root.join(rel))
}
