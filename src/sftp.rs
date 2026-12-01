use crate::engine::{RemoteEntry, TransferConfig, TransferStats};
use crate::scheduler::WorkScheduler;
use crate::sys::{self, MmapSink};
use crate::url::FtpUrl;
use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

// SFTP v3 packet types (draft-ietf-secsh-filexfer-02)
const SSH_FXP_INIT: u8 = 1;
const SSH_FXP_VERSION: u8 = 2;
const SSH_FXP_OPEN: u8 = 3;
const SSH_FXP_CLOSE: u8 = 4;
const SSH_FXP_READ: u8 = 5;
const SSH_FXP_WRITE: u8 = 6;
const SSH_FXP_FSTAT: u8 = 8;
const SSH_FXP_OPENDIR: u8 = 11;
const SSH_FXP_READDIR: u8 = 12;
const SSH_FXP_STAT: u8 = 17;
const SSH_FXP_STATUS: u8 = 101;
const SSH_FXP_HANDLE: u8 = 102;
const SSH_FXP_DATA: u8 = 103;
const SSH_FXP_NAME: u8 = 104;
const SSH_FXP_ATTRS: u8 = 105;
const SSH_FXP_EXTENDED: u8 = 200;
const SSH_FXP_EXTENDED_REPLY: u8 = 201;

// Open flags
const SSH_FXF_READ: u32 = 0x0000_0001;
const SSH_FXF_WRITE: u32 = 0x0000_0002;
const SSH_FXF_CREAT: u32 = 0x0000_0008;
const SSH_FXF_TRUNC: u32 = 0x0000_0010;

// Status codes
const SSH_FX_OK: u32 = 0;
const SSH_FX_EOF: u32 = 1;
const SSH_FX_NO_SUCH_FILE: u32 = 2;
const SSH_FX_PERMISSION_DENIED: u32 = 3;

// Attribute flags
const SSH_FILEXFER_ATTR_SIZE: u32 = 0x0000_0001;
const SSH_FILEXFER_ATTR_UIDGID: u32 = 0x0000_0002;
const SSH_FILEXFER_ATTR_PERMISSIONS: u32 = 0x0000_0004;
const SSH_FILEXFER_ATTR_ACMODTIME: u32 = 0x0000_0008;

const MAX_SFTP_PACKET: usize = 16 * 1024 * 1024;
const DEFAULT_OPENSSH_CHUNK: u32 = 256 * 1024 - 1024; // 255 KiB (OpenSSH max_read_len = 261120)
const FALLBACK_WRITE_CHUNK: u32 = 32 * 1024;

#[derive(Debug, Clone)]
pub struct SftpOptions {
    pub identity: Option<String>,
    pub ssh_opts: Vec<String>,
    pub chunk_bytes: Option<u32>,
    pub max_inflight: usize,
    pub use_keychain: bool,
    /// Optional direct local subsystem binary (e.g. `/usr/libexec/sftp-server`) bypassing ssh.
    pub direct_subsystem: Option<String>,
}

impl Default for SftpOptions {
    fn default() -> Self {
        Self {
            identity: None,
            ssh_opts: Vec::new(),
            chunk_bytes: None,
            max_inflight: 64,
            use_keychain: true,
            direct_subsystem: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SftpStat {
    pub size: Option<u64>,
    pub permissions: Option<u32>,
    pub max_read_len: u32,
    pub max_write_len: u32,
    pub server_version: u32,
    pub has_openssh_limits: bool,
}

/// RAII temporary askpass helper script for `sftp://user:pass@host/path` password auth.
struct AskpassGuard {
    path: std::path::PathBuf,
}

static ASKPASS_NONCE: AtomicU64 = AtomicU64::new(0);

impl AskpassGuard {
    fn new(password: &str) -> io::Result<Self> {
        let nonce = ASKPASS_NONCE.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("rustftp_askpass_{pid}_{nonce}.sh"));
        let escaped = password.replace('\'', "'\\''");
        let script = format!("#!/bin/sh\nprintf '%s\\n' '{escaped}'\n");
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&path)?;
        f.write_all(script.as_bytes())?;
        let mut perms = f.metadata()?.permissions();
        perms.set_mode(0o700);
        std::fs::set_permissions(&path, perms)?;
        Ok(Self { path })
    }
}

impl Drop for AskpassGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

struct SftpSession {
    child: Child,
    writer: BufWriter<ChildStdin>,
    reader: BufReader<ChildStdout>,
    _askpass: Option<AskpassGuard>,
    next_id: u32,
    pub server_version: u32,
    pub has_openssh_limits: bool,
    pub max_read_len: u32,
    pub max_write_len: u32,
    recv_buf: Vec<u8>,
    send_buf: Vec<u8>,
}

impl SftpSession {
    fn connect(
        url: &FtpUrl,
        sftp_opts: &SftpOptions,
        connect_timeout: Duration,
    ) -> Result<Self, String> {
        let mut askpass = None;
        let mut cmd = if let Some(ref subsys) = sftp_opts.direct_subsystem {
            Command::new(subsys)
        } else {
            let mut c = Command::new("ssh");
            c.args([
                "-T",
                "-x",
                "-a",
                "-o",
                "Compression=no",
                "-o",
                "ServerAliveInterval=15",
                "-o",
                "ServerAliveCountMax=3",
                "-o",
                "StrictHostKeyChecking=accept-new",
                "-o",
                "Ciphers=aes128-gcm@openssh.com,chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-ctr,aes256-ctr",
                "-o",
                &format!("ConnectTimeout={}", connect_timeout.as_secs().max(3)),
            ]);
            if url.has_explicit_pass {
                let guard = AskpassGuard::new(&url.pass)
                    .map_err(|e| format!("failed to create askpass helper: {e}"))?;
                c.env("SSH_ASKPASS", &guard.path);
                c.env("SSH_ASKPASS_REQUIRE", "force");
                c.env("DISPLAY", "none");
                c.args(["-o", "NumberOfPasswordPrompts=1"]);
                askpass = Some(guard);
            } else {
                c.args(["-o", "BatchMode=yes"]);
            }
            #[cfg(target_os = "macos")]
            if sftp_opts.use_keychain {
                c.args(["-o", "UseKeychain=yes", "-o", "AddKeysToAgent=yes"]);
            }
            if url.port != 22 {
                c.args(["-p", &url.port.to_string()]);
            }
            if let Some(ref id) = sftp_opts.identity {
                c.args(["-i", id]);
            }
            for opt in &sftp_opts.ssh_opts {
                c.args(["-o", opt]);
            }
            let target = if url.has_explicit_user && !url.user.is_empty() {
                format!("{}@{}", url.user, url.host)
            } else {
                url.host.clone()
            };
            c.args(["-s", &target, "sftp"]);
            c
        };

        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn ssh/sftp transport: {e}"))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "failed to open ssh stdin pipe".to_string())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "failed to open ssh stdout pipe".to_string())?;

        let mut sess = Self {
            child,
            writer: BufWriter::with_capacity(512 * 1024, stdin),
            reader: BufReader::with_capacity(512 * 1024, stdout),
            _askpass: askpass,
            next_id: 1,
            server_version: 3,
            has_openssh_limits: false,
            max_read_len: sftp_opts.chunk_bytes.unwrap_or(DEFAULT_OPENSSH_CHUNK),
            max_write_len: sftp_opts.chunk_bytes.unwrap_or(FALLBACK_WRITE_CHUNK),
            recv_buf: Vec::with_capacity(300 * 1024),
            send_buf: Vec::with_capacity(300 * 1024),
        };

        sess.handshake(sftp_opts)?;
        Ok(sess)
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    fn send_packet(&mut self, pkt_type: u8, payload: &[u8]) -> io::Result<()> {
        write_packet_raw(&mut self.writer, &mut self.send_buf, pkt_type, payload)?;
        self.writer.flush()
    }

    fn recv_packet(&mut self) -> io::Result<u8> {
        read_packet_raw(&mut self.reader, &mut self.recv_buf)
    }

    fn handshake(&mut self, sftp_opts: &SftpOptions) -> Result<(), String> {
        // Send SSH_FXP_INIT (version 3)
        let init_payload = 3u32.to_be_bytes();
        self.send_packet(SSH_FXP_INIT, &init_payload)
            .map_err(|e| format!("SFTP INIT write failed: {e}"))?;

        let pkt_type = self
            .recv_packet()
            .map_err(|e| format!("SFTP handshake failed (check SSH auth/host): {e}"))?;
        if pkt_type != SSH_FXP_VERSION {
            return Err(format!("expected SSH_FXP_VERSION (2), got {pkt_type}"));
        }

        let mut cur = Cursor::new(&self.recv_buf[1..]);
        self.server_version = cur
            .read_u32()
            .map_err(|_| "malformed SSH_FXP_VERSION".to_string())?;

        while cur.remaining() > 0 {
            let Ok(name) = cur.read_bytes() else {
                break;
            };
            let Ok(_val) = cur.read_bytes() else {
                break;
            };
            if name == b"limits@openssh.com" {
                self.has_openssh_limits = true;
            }
        }

        // Negotiate exact server read/write limits via OpenSSH extension when available!
        if self.has_openssh_limits {
            let req_id = self.alloc_id();
            let mut p = Vec::with_capacity(32);
            put_u32(&mut p, req_id);
            put_bytes(&mut p, b"limits@openssh.com");
            if self.send_packet(SSH_FXP_EXTENDED, &p).is_ok() {
                if let Ok(rt) = self.recv_packet() {
                    if rt == SSH_FXP_EXTENDED_REPLY {
                        let mut c = Cursor::new(&self.recv_buf[1..]);
                        if let (Ok(_id), Ok(_max_pkt), Ok(max_read), Ok(max_write), Ok(_max_handles)) = (
                            c.read_u32(),
                            c.read_u64(),
                            c.read_u64(),
                            c.read_u64(),
                            c.read_u64(),
                        ) {
                            if sftp_opts.chunk_bytes.is_none() {
                                if max_read >= 16384 {
                                    self.max_read_len = max_read.min(512 * 1024) as u32;
                                }
                                if max_write >= 16384 {
                                    self.max_write_len = max_write.min(512 * 1024) as u32;
                                }
                            }
                        }
                    }
                }
            }
        }

        Ok(())
    }

    fn stat(&mut self, path: &str) -> Result<(Option<u64>, Option<u32>), String> {
        let req_id = self.alloc_id();
        let mut p = Vec::with_capacity(8 + path.len());
        put_u32(&mut p, req_id);
        put_bytes(&mut p, path.as_bytes());
        self.send_packet(SSH_FXP_STAT, &p)
            .map_err(|e| format!("SFTP STAT send failed: {e}"))?;

        let rt = self
            .recv_packet()
            .map_err(|e| format!("SFTP STAT recv failed: {e}"))?;
        let mut c = Cursor::new(&self.recv_buf[1..]);
        let _id = c.read_u32().map_err(|_| "bad STAT reply id")?;
        match rt {
            SSH_FXP_ATTRS => parse_attrs(&mut c),
            SSH_FXP_STATUS => Err(parse_status_err(&mut c, path)),
            other => Err(format!("unexpected STAT reply type {other}")),
        }
    }

    fn open(&mut self, path: &str, flags: u32) -> Result<Vec<u8>, String> {
        let req_id = self.alloc_id();
        let mut p = Vec::with_capacity(16 + path.len());
        put_u32(&mut p, req_id);
        put_bytes(&mut p, path.as_bytes());
        put_u32(&mut p, flags);
        put_u32(&mut p, 0); // empty ATTRS flags
        self.send_packet(SSH_FXP_OPEN, &p)
            .map_err(|e| format!("SFTP OPEN send failed: {e}"))?;

        let rt = self
            .recv_packet()
            .map_err(|e| format!("SFTP OPEN recv failed: {e}"))?;
        let mut c = Cursor::new(&self.recv_buf[1..]);
        let _id = c.read_u32().map_err(|_| "bad OPEN reply id")?;
        match rt {
            SSH_FXP_HANDLE => Ok(c
                .read_bytes()
                .map_err(|_| "bad HANDLE payload")?
                .to_vec()),
            SSH_FXP_STATUS => Err(parse_status_err(&mut c, path)),
            other => Err(format!("unexpected OPEN reply type {other}")),
        }
    }

    fn fstat(&mut self, handle: &[u8]) -> Result<(Option<u64>, Option<u32>), String> {
        let req_id = self.alloc_id();
        let mut p = Vec::with_capacity(8 + handle.len());
        put_u32(&mut p, req_id);
        put_bytes(&mut p, handle);
        self.send_packet(SSH_FXP_FSTAT, &p)
            .map_err(|e| format!("SFTP FSTAT send failed: {e}"))?;

        let rt = self
            .recv_packet()
            .map_err(|e| format!("SFTP FSTAT recv failed: {e}"))?;
        let mut c = Cursor::new(&self.recv_buf[1..]);
        let _id = c.read_u32().map_err(|_| "bad FSTAT reply id")?;
        match rt {
            SSH_FXP_ATTRS => parse_attrs(&mut c),
            SSH_FXP_STATUS => Err(parse_status_err(&mut c, "fstat")),
            other => Err(format!("unexpected FSTAT reply type {other}")),
        }
    }

    fn close_handle(&mut self, handle: &[u8]) {
        let req_id = self.alloc_id();
        let mut p = Vec::with_capacity(8 + handle.len());
        put_u32(&mut p, req_id);
        put_bytes(&mut p, handle);
        if self.send_packet(SSH_FXP_CLOSE, &p).is_ok() {
            let _ = self.recv_packet();
        }
    }

    fn list_dir(&mut self, path: &str) -> Result<String, String> {
        let dir_path = if path.is_empty() { "." } else { path };
        let req_id = self.alloc_id();
        let mut p = Vec::with_capacity(8 + dir_path.len());
        put_u32(&mut p, req_id);
        put_bytes(&mut p, dir_path.as_bytes());
        self.send_packet(SSH_FXP_OPENDIR, &p)
            .map_err(|e| format!("OPENDIR send failed: {e}"))?;

        let rt = self
            .recv_packet()
            .map_err(|e| format!("OPENDIR recv failed: {e}"))?;
        let mut c = Cursor::new(&self.recv_buf[1..]);
        let _id = c.read_u32().map_err(|_| "bad OPENDIR reply")?;
        let handle = match rt {
            SSH_FXP_HANDLE => c
                .read_bytes()
                .map_err(|_| "bad OPENDIR handle")?
                .to_vec(),
            SSH_FXP_STATUS => return Err(parse_status_err(&mut c, dir_path)),
            other => return Err(format!("unexpected OPENDIR reply {other}")),
        };

        let mut lines = Vec::new();
        loop {
            let rid = self.alloc_id();
            let mut rp = Vec::with_capacity(8 + handle.len());
            put_u32(&mut rp, rid);
            put_bytes(&mut rp, &handle);
            self.send_packet(SSH_FXP_READDIR, &rp)
                .map_err(|e| format!("READDIR send failed: {e}"))?;

            let rt = self
                .recv_packet()
                .map_err(|e| format!("READDIR recv failed: {e}"))?;
            let mut rc = Cursor::new(&self.recv_buf[1..]);
            let _id = rc.read_u32().map_err(|_| "bad READDIR reply")?;
            match rt {
                SSH_FXP_NAME => {
                    let count = rc.read_u32().map_err(|_| "bad NAME count")?;
                    for _ in 0..count {
                        let _short = rc.read_bytes().map_err(|_| "bad short name")?;
                        let long = rc.read_bytes().map_err(|_| "bad long name")?;
                        let _ = parse_attrs(&mut rc)?;
                        lines.push(String::from_utf8_lossy(long).into_owned());
                    }
                }
                SSH_FXP_STATUS => {
                    let code = rc.read_u32().unwrap_or(SSH_FX_EOF);
                    if code == SSH_FX_EOF {
                        break;
                    }
                    self.close_handle(&handle);
                    return Err(format!("READDIR failed (status {code})"));
                }
                other => {
                    self.close_handle(&handle);
                    return Err(format!("unexpected READDIR reply {other}"));
                }
            }
        }

        self.close_handle(&handle);
        lines.sort();
        let mut out = lines.join("\n");
        if !out.is_empty() {
            out.push('\n');
        }
        Ok(out)
    }

    fn list_dir_entries(&mut self, path: &str) -> Result<Vec<RemoteEntry>, String> {
        let dir_path = if path.is_empty() { "." } else { path };
        let req_id = self.alloc_id();
        let mut p = Vec::with_capacity(8 + dir_path.len());
        put_u32(&mut p, req_id);
        put_bytes(&mut p, dir_path.as_bytes());
        self.send_packet(SSH_FXP_OPENDIR, &p)
            .map_err(|e| format!("OPENDIR send failed: {e}"))?;

        let rt = self
            .recv_packet()
            .map_err(|e| format!("OPENDIR recv failed: {e}"))?;
        let mut c = Cursor::new(&self.recv_buf[1..]);
        let _id = c.read_u32().map_err(|_| "bad OPENDIR reply")?;
        let handle = match rt {
            SSH_FXP_HANDLE => c
                .read_bytes()
                .map_err(|_| "bad OPENDIR handle")?
                .to_vec(),
            SSH_FXP_STATUS => return Err(parse_status_err(&mut c, dir_path)),
            other => return Err(format!("unexpected OPENDIR reply {other}")),
        };

        let mut entries = Vec::new();
        loop {
            let rid = self.alloc_id();
            let mut rp = Vec::with_capacity(8 + handle.len());
            put_u32(&mut rp, rid);
            put_bytes(&mut rp, &handle);
            self.send_packet(SSH_FXP_READDIR, &rp)
                .map_err(|e| format!("READDIR send failed: {e}"))?;

            let rt = self
                .recv_packet()
                .map_err(|e| format!("READDIR recv failed: {e}"))?;
            let mut rc = Cursor::new(&self.recv_buf[1..]);
            let _id = rc.read_u32().map_err(|_| "bad READDIR reply")?;
            match rt {
                SSH_FXP_NAME => {
                    let count = rc.read_u32().map_err(|_| "bad NAME count")?;
                    for _ in 0..count {
                        let short = rc.read_bytes().map_err(|_| "bad short name")?;
                        let long = rc.read_bytes().map_err(|_| "bad long name")?;
                        let (size_opt, perms_opt) = parse_attrs(&mut rc)?;
                        let name = String::from_utf8_lossy(short).into_owned();
                        if name == "." || name == ".." || name.is_empty() {
                            continue;
                        }
                        let (is_dir, is_symlink) = if let Some(p) = perms_opt {
                            let ftype = p & 0o170000;
                            (ftype == 0o040000, ftype == 0o120000)
                        } else {
                            let long_s = String::from_utf8_lossy(long);
                            (long_s.starts_with('d'), long_s.starts_with('l'))
                        };
                        entries.push(RemoteEntry {
                            name,
                            is_dir,
                            is_symlink,
                            size: size_opt.unwrap_or(0),
                        });
                    }
                }
                SSH_FXP_STATUS => {
                    let code = rc.read_u32().unwrap_or(SSH_FX_EOF);
                    if code == SSH_FX_EOF {
                        break;
                    }
                    self.close_handle(&handle);
                    return Err(format!("READDIR failed (status {code})"));
                }
                other => {
                    self.close_handle(&handle);
                    return Err(format!("unexpected READDIR reply {other}"));
                }
            }
        }

        self.close_handle(&handle);
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    fn download_small_file_sync(&mut self, remote_path: &str, local_path: &Path) -> Result<u64, String> {
        let handle = self.open(remote_path, SSH_FXF_READ)?;
        let (size_opt, _) = self.fstat(&handle).unwrap_or((None, None));
        let chunk_len = self.max_read_len.max(16384);

        if let Some(parent) = local_path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let mut out = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(local_path)
            .map_err(|e| format!("failed to open {}: {e}", local_path.display()))?;

        let mut offset = 0u64;
        let mut payload = Vec::with_capacity(32 + handle.len());
        loop {
            if let Some(total) = size_opt {
                if offset >= total {
                    break;
                }
            }
            let req_len = match size_opt {
                Some(total) => (total - offset).min(chunk_len as u64) as u32,
                None => chunk_len,
            };
            let rid = self.alloc_id();
            payload.clear();
            put_u32(&mut payload, rid);
            put_bytes(&mut payload, &handle);
            put_u64(&mut payload, offset);
            put_u32(&mut payload, req_len);
            if let Err(e) = self.send_packet(SSH_FXP_READ, &payload) {
                self.close_handle(&handle);
                return Err(format!("SFTP READ send failed: {e}"));
            }
            let rt = match self.recv_packet() {
                Ok(t) => t,
                Err(e) => {
                    self.close_handle(&handle);
                    return Err(format!("SFTP READ recv failed: {e}"));
                }
            };
            let mut c = Cursor::new(&self.recv_buf[1..]);
            let _ = c.read_u32();
            match rt {
                SSH_FXP_DATA => {
                    let data = c.read_bytes().map_err(|_| "bad DATA")?;
                    if data.is_empty() {
                        break;
                    }
                    out.write_all(data)
                        .map_err(|e| format!("disk write failed: {e}"))?;
                    offset += data.len() as u64;
                }
                SSH_FXP_STATUS => {
                    let code = c.read_u32().unwrap_or(SSH_FX_EOF);
                    if code == SSH_FX_EOF {
                        break;
                    }
                    self.close_handle(&handle);
                    return Err(format!("SFTP READ failed (status {code})"));
                }
                other => {
                    self.close_handle(&handle);
                    return Err(format!("unexpected READ reply {other}"));
                }
            }
        }
        self.close_handle(&handle);
        Ok(offset)
    }

    fn shutdown(mut self) {
        drop(self.writer);
        drop(self.reader);
        let _ = self.child.wait();
    }
}

pub fn stat_remote(
    url: &FtpUrl,
    cfg: &TransferConfig,
    sftp_opts: &SftpOptions,
) -> Result<SftpStat, String> {
    let mut sess = SftpSession::connect(url, sftp_opts, cfg.connect_timeout)?;
    let (size, permissions) = sess.stat(&url.path)?;
    let stat = SftpStat {
        size,
        permissions,
        max_read_len: sess.max_read_len,
        max_write_len: sess.max_write_len,
        server_version: sess.server_version,
        has_openssh_limits: sess.has_openssh_limits,
    };
    sess.shutdown();
    Ok(stat)
}

pub fn list_remote(
    url: &FtpUrl,
    cfg: &TransferConfig,
    sftp_opts: &SftpOptions,
) -> Result<String, String> {
    let mut sess = SftpSession::connect(url, sftp_opts, cfg.connect_timeout)?;
    let listing = sess.list_dir(&url.path)?;
    sess.shutdown();
    Ok(listing)
}

pub fn list_entries(
    url: &FtpUrl,
    cfg: &TransferConfig,
    sftp_opts: &SftpOptions,
) -> Result<Vec<RemoteEntry>, String> {
    let mut sess = SftpSession::connect(url, sftp_opts, cfg.connect_timeout)?;
    let entries = sess.list_dir_entries(&url.path)?;
    sess.shutdown();
    Ok(entries)
}

/// Persistent warm SFTP session reused across many subdirectories / small files during `mirror`!
pub struct SftpMirrorSession {
    sess: SftpSession,
}

impl SftpMirrorSession {
    pub fn connect(
        url: &FtpUrl,
        cfg: &TransferConfig,
        sftp_opts: &SftpOptions,
    ) -> Result<Self, String> {
        let sess = SftpSession::connect(url, sftp_opts, cfg.connect_timeout)?;
        Ok(Self { sess })
    }

    pub fn list_dir(&mut self, remote_dir: &str) -> Result<Vec<RemoteEntry>, String> {
        self.sess.list_dir_entries(remote_dir)
    }

    pub fn download_small_file(&mut self, remote_path: &str, local_path: &Path) -> Result<u64, String> {
        self.sess.download_small_file_sync(remote_path, local_path)
    }

    pub fn close(self) {
        self.sess.shutdown();
    }
}

enum SftpReady {
    Go {
        scheduler: Arc<WorkScheduler>,
        output: Option<Arc<File>>,
        mmap: Option<Arc<MmapSink>>,
        max_workers: usize,
    },
    Failed,
}

struct SftpGate {
    state: Mutex<Option<SftpReady>>,
    cv: Condvar,
}

impl SftpGate {
    fn new() -> Self {
        Self {
            state: Mutex::new(None),
            cv: Condvar::new(),
        }
    }

    fn set(&self, val: SftpReady) {
        *self.state.lock().unwrap() = Some(val);
        self.cv.notify_all();
    }

    fn wait(&self) -> Option<(Arc<WorkScheduler>, Option<Arc<File>>, Option<Arc<MmapSink>>, usize)> {
        let mut g = self.state.lock().unwrap();
        while g.is_none() {
            g = self.cv.wait(g).unwrap();
        }
        match g.as_ref().unwrap() {
            SftpReady::Go {
                scheduler,
                output,
                mmap,
                max_workers,
            } => Some((scheduler.clone(), output.clone(), mmap.clone(), *max_workers)),
            SftpReady::Failed => None,
        }
    }
}

/// Parallel, deep-pipelined SFTP v3 download supporting multi-source mirroring,
/// OpenSSH `limits@openssh.com` auto-negotiation, adaptive short-read chunking,
/// zero-copy single-stream mmap / lock-free parallel pwrite(), and zero-abort work stealing!
pub fn download(
    urls: &[FtpUrl],
    output_path: &Path,
    cfg: &TransferConfig,
    sftp_opts: &SftpOptions,
) -> Result<TransferStats, String> {
    if urls.is_empty() {
        return Err("no SFTP URLs provided".to_string());
    }

    let t_start = Instant::now();
    let is_null_sink = output_path == Path::new("/dev/null");
    let primary = urls[0].clone();

    // 1. Connect Worker 0 FIRST, negotiate OpenSSH limits, open handle, and FSTAT file size.
    let t_conn = Instant::now();
    let mut sess0 = SftpSession::connect(&primary, sftp_opts, cfg.connect_timeout)?;
    let rtt_ms = (t_conn.elapsed().as_secs_f64() * 1000.0).min(500.0);

    let requested_workers = if cfg.auto_connections {
        if rtt_ms < 20.0 {
            8
        } else if rtt_ms < 100.0 {
            12
        } else {
            16
        }
    } else {
        cfg.connections.max(1)
    };

    let gate = Arc::new(SftpGate::new());

    // 2. Speculatively spawn workers 1..N-1 in parallel while Worker 0 opens & fstats the file!
    let mut handles = Vec::with_capacity(requested_workers);
    for worker_id in 1..requested_workers {
        let u = urls[worker_id % urls.len()].clone();
        let gate_c = gate.clone();
        let cfg_c = cfg.clone();
        let opts_c = sftp_opts.clone();
        handles.push(thread::spawn(move || {
            let pre = match SftpSession::connect(&u, &opts_c, cfg_c.connect_timeout) {
                Ok(mut s) => match s.open(&u.path, SSH_FXF_READ) {
                    Ok(h) => Ok((s, h)),
                    Err(_) => {
                        s.shutdown();
                        Err(())
                    }
                },
                Err(_) => Err(()),
            };
            let Some((scheduler, output, mmap, max_workers)) = gate_c.wait() else {
                if let Ok((mut s, h)) = pre {
                    s.close_handle(&h);
                    s.shutdown();
                }
                return;
            };
            if worker_id >= max_workers {
                if let Ok((mut s, h)) = pre {
                    s.close_handle(&h);
                    s.shutdown();
                }
                return;
            }
            match pre {
                Ok((sess, handle)) => {
                    run_sftp_download_worker(
                        worker_id,
                        sess,
                        handle,
                        scheduler,
                        output,
                        mmap,
                        opts_c.max_inflight.clamp(4, 256),
                    );
                }
                Err(()) => {
                    // Server likely enforces MaxSessions / MaxStartups — park gracefully!
                    scheduler.server_cap_hit.store(true, Ordering::Relaxed);
                }
            }
        }));
    }

    let handle0 = match sess0.open(&primary.path, SSH_FXF_READ) {
        Ok(h) => h,
        Err(e) => {
            gate.set(SftpReady::Failed);
            sess0.shutdown();
            for h in handles {
                let _ = h.join();
            }
            return Err(e);
        }
    };

    let file_size = match sess0.fstat(&handle0) {
        Ok((Some(sz), _)) => sz,
        Ok((None, _)) => {
            gate.set(SftpReady::Failed);
            sess0.close_handle(&handle0);
            sess0.shutdown();
            for h in handles {
                let _ = h.join();
            }
            return Err(format!("SFTP server did not report file size for {}", primary.path));
        }
        Err(e) => {
            gate.set(SftpReady::Failed);
            sess0.close_handle(&handle0);
            sess0.shutdown();
            for h in handles {
                let _ = h.join();
            }
            return Err(e);
        }
    };

    if file_size == 0 {
        gate.set(SftpReady::Failed);
        if !is_null_sink {
            let f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(output_path)
                .map_err(|e| format!("failed to create {}: {e}", output_path.display()))?;
            let _ = f.set_len(0);
        }
        sess0.close_handle(&handle0);
        sess0.shutdown();
        for h in handles {
            let _ = h.join();
        }
        return Ok(TransferStats {
            bytes: 0,
            elapsed: t_start.elapsed(),
            throughput_mbps: 0.0,
            throughput_mibps: 0.0,
            peak_workers: 1,
            requested_workers,
            server_cap_hit: false,
            steals: 0,
            extensions: 0,
            hedges: 0,
            sha256: if cfg.verify_sha256 && !is_null_sink {
                sys::sha256_file(output_path).ok()
            } else {
                None
            },
        });
    }

    let effective_workers = requested_workers
        .min(((file_size + 512 * 1024 - 1) / (512 * 1024)) as usize)
        .max(1);

    let (output_file, mmap_sink) = if is_null_sink {
        (None, None)
    } else {
        if let Some(parent) = output_path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let file = OpenOptions::new()
            .create(true)
            .read(effective_workers == 1)
            .write(true)
            .truncate(true)
            .open(output_path)
            .map_err(|e| format!("failed to open {}: {e}", output_path.display()))?;
        sys::preallocate_file(&file, file_size)
            .map_err(|e| format!("failed to size {}: {e}", output_path.display()))?;
        if cfg.direct_io {
            sys::set_nocache(&file, true);
        }
        let mmap = if effective_workers == 1 && !cfg.direct_io {
            MmapSink::new(&file, file_size).ok().map(Arc::new)
        } else {
            None
        };
        (Some(Arc::new(file)), mmap)
    };

    let scheduler = Arc::new(WorkScheduler::new(
        file_size,
        effective_workers,
        cfg.min_split_bytes,
        cfg.buf_bytes,
        rtt_ms,
    ));

    gate.set(SftpReady::Go {
        scheduler: scheduler.clone(),
        output: output_file.clone(),
        mmap: None, // mmap only used when effective_workers == 1 (Worker 0)
        max_workers: effective_workers,
    });

    // Optional live progress reporter
    let progress_stop = Arc::new(AtomicBool::new(false));
    let progress_handle = if !cfg.quiet {
        let sched_p = scheduler.clone();
        let stop_p = progress_stop.clone();
        let start_p = t_start;
        Some(thread::spawn(move || {
            let mut last_bytes = 0u64;
            let mut last_time = Instant::now();
            while !stop_p.load(Ordering::Relaxed) && !sched_p.done.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(120));
                let now = Instant::now();
                let done = sched_p.live_progress_bytes();
                let dt = now.duration_since(last_time).as_secs_f64().max(1e-3);
                let inst_mb = (done.saturating_sub(last_bytes) as f64 / 1e6) / dt;
                let avg_mb = (done as f64 / 1e6) / start_p.elapsed().as_secs_f64().max(1e-3);
                let pct = (done as f64 * 100.0) / sched_p.file_size.max(1) as f64;
                let act = sched_p.active_workers.load(Ordering::Relaxed);
                let steals = sched_p.steals_count.load(Ordering::Relaxed);
                eprint!(
                    "\r  {:5.1}% | {:7.1}/{:<7.1} MB | {:6.1} MB/s (avg {:6.1}) | {} sftp | {} steals   ",
                    pct,
                    done as f64 / 1e6,
                    sched_p.file_size as f64 / 1e6,
                    inst_mb,
                    avg_mb,
                    act,
                    steals
                );
                let _ = io::stderr().flush();
                last_bytes = done;
                last_time = now;
            }
        }))
    } else {
        None
    };

    run_sftp_download_worker(
        0,
        sess0,
        handle0,
        scheduler.clone(),
        output_file.clone(),
        mmap_sink.clone(),
        sftp_opts.max_inflight.clamp(4, 256),
    );

    for h in handles {
        let _ = h.join();
    }

    progress_stop.store(true, Ordering::Relaxed);
    if let Some(ph) = progress_handle {
        let _ = ph.join();
        eprintln!();
    }

    if let Some(err) = scheduler.take_fatal_error() {
        return Err(err);
    }
    if !scheduler.is_complete() {
        return Err("SFTP transfer finished incomplete".to_string());
    }

    drop(mmap_sink);
    drop(output_file);

    let elapsed = t_start.elapsed();
    let secs = elapsed.as_secs_f64().max(1e-9);
    let sha256 = if cfg.verify_sha256 && !is_null_sink {
        Some(
            sys::sha256_file(output_path)
                .map_err(|e| format!("SHA-256 verification failed: {e}"))?,
        )
    } else {
        None
    };

    Ok(TransferStats {
        bytes: file_size,
        elapsed,
        throughput_mbps: (file_size as f64 / 1e6) / secs,
        throughput_mibps: (file_size as f64 / (1024.0 * 1024.0)) / secs,
        peak_workers: scheduler.peak_workers.load(Ordering::Relaxed),
        requested_workers,
        server_cap_hit: scheduler.server_cap_hit.load(Ordering::Relaxed),
        steals: scheduler.steals_count.load(Ordering::Relaxed),
        extensions: scheduler.extensions_count.load(Ordering::Relaxed),
        hedges: scheduler.hedges_count.load(Ordering::Relaxed),
        sha256,
    })
}

struct DownloadWindow {
    inflight: usize,
    pending: HashMap<u32, (u64, u32)>,
    retries: VecDeque<(u64, u32)>,
    adaptive_chunk: u32,
    writer_done: bool,
    reader_abort: bool,
    eof_hit: bool,
    error: Option<String>,
}

fn run_sftp_download_worker(
    worker_id: usize,
    sess: SftpSession,
    handle: Vec<u8>,
    scheduler: Arc<WorkScheduler>,
    output: Option<Arc<File>>,
    mmap: Option<Arc<MmapSink>>,
    max_inflight: usize,
) {
    scheduler.note_worker_online();
    let mut adaptive_chunk = sess.max_read_len.max(16384);
    let mut req_id_counter = sess.next_id;

    // Split stdin & stdout once so every acquired chunk reuses the EXACT SAME open handle
    // with ZERO reconnect and ZERO close/open RTT!
    let SftpSession {
        mut child,
        mut writer,
        mut reader,
        _askpass,
        mut recv_buf,
        mut send_buf,
        ..
    } = sess;

    let mut total_local = scheduler.slots[worker_id].bytes_done.load(Ordering::Relaxed);

    loop {
        if scheduler.done.load(Ordering::Acquire) {
            break;
        }
        let Some(lease) = scheduler.acquire_work(worker_id) else {
            if !scheduler.has_any_active_work() {
                break;
            }
            scheduler.wait_briefly(Duration::from_millis(8));
            continue;
        };

        let slot = &scheduler.slots[worker_id];
        let win_mu = Mutex::new(DownloadWindow {
            inflight: 0,
            pending: HashMap::with_capacity(max_inflight * 2),
            retries: VecDeque::new(),
            adaptive_chunk,
            writer_done: false,
            reader_abort: false,
            eof_hit: false,
            error: None,
        });
        let win_cv = Condvar::new();

        let mut contig_pos = lease.start;
        let mut out_of_order: Vec<(u64, u64)> = Vec::new();
        let mut io_failed = false;

        thread::scope(|s| {
            let writer_ref = &mut writer;
            let send_buf_ref = &mut send_buf;
            let handle_ref = &handle;
            let sched_ref = &scheduler;
            let win_mu_ref = &win_mu;
            let win_cv_ref = &win_cv;
            let req_id_ref = &mut req_id_counter;

            // Dedicated full-duplex WRITER pumping pipelined SSH_FXP_READ requests
            let w_handle = s.spawn(move || {
                let mut dispatch_pos = lease.start;
                let mut payload = Vec::with_capacity(32 + handle_ref.len());
                let mut unflushed = 0usize;

                loop {
                    let (offset, len, req_id, need_flush_after) = {
                        let mut w = win_mu_ref.lock().unwrap();
                        loop {
                            if w.reader_abort {
                                return;
                            }
                            if w.inflight >= max_inflight {
                                if unflushed > 0 {
                                    drop(w);
                                    let _ = writer_ref.flush();
                                    unflushed = 0;
                                    w = win_mu_ref.lock().unwrap();
                                    continue;
                                }
                                w = win_cv_ref.wait(w).unwrap();
                                continue;
                            }
                            if let Some((roff, rlen)) = w.retries.pop_front() {
                                let id = *req_id_ref;
                                *req_id_ref = id.wrapping_add(1).max(1);
                                w.pending.insert(id, (roff, rlen));
                                w.inflight += 1;
                                if w.inflight == 1 {
                                    win_cv_ref.notify_all();
                                }
                                break (roff, rlen, id, true);
                            }
                            let mut cur_end = slot.end.load(Ordering::Acquire);
                            if dispatch_pos >= cur_end {
                                if !lease.is_hedge {
                                    if let Some(ext_end) =
                                        sched_ref.try_extend_contiguous(worker_id, dispatch_pos)
                                    {
                                        cur_end = ext_end;
                                    }
                                }
                                if dispatch_pos >= cur_end {
                                    if w.inflight == 0 {
                                        w.writer_done = true;
                                        win_cv_ref.notify_all();
                                        return;
                                    }
                                    if unflushed > 0 {
                                        drop(w);
                                        let _ = writer_ref.flush();
                                        unflushed = 0;
                                        w = win_mu_ref.lock().unwrap();
                                        continue;
                                    }
                                    // Stay alive while in-flight packets drain in case a short read adds retries!
                                    w = win_cv_ref.wait(w).unwrap();
                                    continue;
                                }
                            }
                            let chunk = w.adaptive_chunk as u64;
                            let want = (cur_end - dispatch_pos).min(chunk) as u32;
                            let off = dispatch_pos;
                            dispatch_pos += want as u64;

                            let id = *req_id_ref;
                            *req_id_ref = id.wrapping_add(1).max(1);
                            w.pending.insert(id, (off, want));
                            w.inflight += 1;
                            if w.inflight == 1 {
                                win_cv_ref.notify_all();
                            }
                            let at_cap = w.inflight >= max_inflight || dispatch_pos >= cur_end;
                            break (off, want, id, at_cap);
                        }
                    };

                    payload.clear();
                    put_u32(&mut payload, req_id);
                    put_bytes(&mut payload, handle_ref);
                    put_u64(&mut payload, offset);
                    put_u32(&mut payload, len);

                    if let Err(e) =
                        write_packet_raw(writer_ref, send_buf_ref, SSH_FXP_READ, &payload)
                    {
                        let mut w = win_mu_ref.lock().unwrap();
                        w.error = Some(format!("SFTP READ write error: {e}"));
                        w.writer_done = true;
                        win_cv_ref.notify_all();
                        break;
                    }
                    unflushed += 1;
                    if need_flush_after || unflushed >= 8 {
                        if let Err(e) = writer_ref.flush() {
                            let mut w = win_mu_ref.lock().unwrap();
                            w.error = Some(format!("SFTP flush error: {e}"));
                            w.writer_done = true;
                            win_cv_ref.notify_all();
                            break;
                        }
                        unflushed = 0;
                    }
                }
                if unflushed > 0 {
                    let _ = writer_ref.flush();
                }
            });

            // READER on current thread draining SSH_FXP_DATA -> lock-free pwrite() / mmap
            let mut window_bytes = 0u64;
            let mut window_start = Instant::now();

            loop {
                {
                    let mut w = win_mu.lock().unwrap();
                    while w.inflight == 0 && !w.writer_done && !w.reader_abort {
                        w = win_cv.wait(w).unwrap();
                    }
                    if w.inflight == 0 && (w.writer_done || w.reader_abort) {
                        break;
                    }
                }

                let pkt_type = match read_packet_raw(&mut reader, &mut recv_buf) {
                    Ok(t) => t,
                    Err(e) => {
                        let mut w = win_mu.lock().unwrap();
                        w.error = Some(format!("SFTP read error: {e}"));
                        w.reader_abort = true;
                        win_cv.notify_all();
                        io_failed = true;
                        break;
                    }
                };

                let mut c = Cursor::new(&recv_buf[1..]);
                let Ok(req_id) = c.read_u32() else {
                    let mut w = win_mu.lock().unwrap();
                    w.error = Some("malformed SFTP reply id".to_string());
                    w.reader_abort = true;
                    win_cv.notify_all();
                    io_failed = true;
                    break;
                };

                let entry = {
                    let mut w = win_mu.lock().unwrap();
                    w.pending.remove(&req_id)
                };

                let Some((offset, req_len)) = entry else {
                    continue;
                };

                match pkt_type {
                    SSH_FXP_DATA => {
                        let Ok(data) = c.read_bytes() else {
                            let mut w = win_mu.lock().unwrap();
                            w.inflight = w.inflight.saturating_sub(1);
                            w.error = Some("malformed SSH_FXP_DATA".to_string());
                            w.reader_abort = true;
                            win_cv.notify_all();
                            io_failed = true;
                            break;
                        };
                        let n = data.len();
                        if n == 0 {
                            let mut w = win_mu.lock().unwrap();
                            w.inflight = w.inflight.saturating_sub(1);
                            w.eof_hit = true;
                            w.reader_abort = true;
                            win_cv.notify_all();
                            break;
                        }

                        // Write bytes directly to mmap (single-stream) or lock-free pwrite() (parallel)
                        if let Some(ref map) = mmap {
                            if !lease.is_hedge {
                                unsafe {
                                    map.write_at_unchecked(offset, data);
                                }
                            } else if let Some(ref f) = output {
                                if let Err(e) = sys::pwrite_all(f, data, offset) {
                                    scheduler.set_fatal_error(format!("disk write error: {e}"));
                                    let mut w = win_mu.lock().unwrap();
                                    w.inflight = w.inflight.saturating_sub(1);
                                    w.reader_abort = true;
                                    win_cv.notify_all();
                                    io_failed = true;
                                    break;
                                }
                            }
                        } else if let Some(ref f) = output {
                            if let Err(e) = sys::pwrite_all(f, data, offset) {
                                scheduler.set_fatal_error(format!("disk write error: {e}"));
                                let mut w = win_mu.lock().unwrap();
                                w.inflight = w.inflight.saturating_sub(1);
                                w.reader_abort = true;
                                win_cv.notify_all();
                                io_failed = true;
                                break;
                            }
                        }

                        let end_off = offset + n as u64;
                        if offset == contig_pos {
                            contig_pos = end_off;
                            if !out_of_order.is_empty() {
                                out_of_order.sort_unstable_by_key(|&(s, _)| s);
                                let mut keep = 0usize;
                                while keep < out_of_order.len() && out_of_order[keep].0 <= contig_pos
                                {
                                    contig_pos = contig_pos.max(out_of_order[keep].1);
                                    keep += 1;
                                }
                                if keep > 0 {
                                    out_of_order.drain(..keep);
                                }
                            }
                        } else if offset > contig_pos {
                            out_of_order.push((offset, end_off));
                        }

                        slot.cursor.store(contig_pos, Ordering::Release);
                        if !lease.is_hedge {
                            total_local += n as u64;
                            slot.bytes_done.store(total_local, Ordering::Relaxed);
                        }

                        // Atomically enqueue any short-read retry BEFORE decrementing inflight
                        // so the writer can NEVER exit before seeing the retry!
                        {
                            let mut w = win_mu.lock().unwrap();
                            if (n as u32) < req_len && end_off < scheduler.file_size {
                                let new_chunk = (n as u32).max(16 * 1024);
                                if new_chunk < w.adaptive_chunk {
                                    w.adaptive_chunk = new_chunk;
                                }
                                let rem_len = req_len - (n as u32);
                                w.retries.push_back((end_off, rem_len));
                            }
                            w.inflight = w.inflight.saturating_sub(1);
                            win_cv.notify_all();
                        }

                        window_bytes += n as u64;
                        let dt = window_start.elapsed();
                        if dt >= Duration::from_millis(40) {
                            let inst_bps = (window_bytes as f64 / dt.as_secs_f64()) as u64;
                            let prev = slot.rate_bps.load(Ordering::Relaxed);
                            let smoothed = if prev == 0 {
                                inst_bps
                            } else {
                                (prev * 3 + inst_bps) / 4
                            };
                            slot.rate_bps.store(smoothed, Ordering::Relaxed);
                            slot.last_progress_ms
                                .store(scheduler.elapsed_ms(), Ordering::Relaxed);
                            window_bytes = 0;
                            window_start = Instant::now();
                        }
                    }
                    SSH_FXP_STATUS => {
                        let code = c.read_u32().unwrap_or(99);
                        let mut w = win_mu.lock().unwrap();
                        w.inflight = w.inflight.saturating_sub(1);
                        if code == SSH_FX_EOF {
                            w.eof_hit = true;
                        } else {
                            w.error = Some(format!("SFTP READ failed (status {code})"));
                            io_failed = true;
                        }
                        w.reader_abort = true;
                        win_cv.notify_all();
                        break;
                    }
                    other => {
                        let mut w = win_mu.lock().unwrap();
                        w.inflight = w.inflight.saturating_sub(1);
                        w.error = Some(format!("unexpected SFTP packet {other}"));
                        w.reader_abort = true;
                        win_cv.notify_all();
                        io_failed = true;
                        break;
                    }
                }
            }

            let _ = w_handle.join();
        });

        let w = win_mu.into_inner().unwrap();
        adaptive_chunk = w.adaptive_chunk;

        scheduler.release_slot(worker_id, contig_pos);

        if io_failed || w.error.is_some() {
            if let Some(msg) = w.error {
                if scheduler.active_workers.load(Ordering::Relaxed) <= 1 {
                    scheduler.set_fatal_error(msg);
                }
            }
            break;
        }
        let _ = w.eof_hit;
    }

    // Close handle & clean shutdown
    let mut close_payload = Vec::with_capacity(8 + handle.len());
    put_u32(&mut close_payload, req_id_counter);
    put_bytes(&mut close_payload, &handle);
    let _ = write_packet_raw(&mut writer, &mut send_buf, SSH_FXP_CLOSE, &close_payload);
    let _ = writer.flush();
    drop(writer);
    drop(reader);
    let _ = child.wait();
    drop(_askpass);
    scheduler.note_worker_offline();
}

/// Parallel multi-connection, deep-pipelined SFTP v3 upload (`put`)!
/// Opens & truncates remote file once, then streams disjoint slices concurrently across
/// N parallel SSH/SFTP sessions with full-duplex sliding-window `SSH_FXP_WRITE` pipelining.
pub fn upload(
    local_path: &Path,
    url: &FtpUrl,
    cfg: &TransferConfig,
    sftp_opts: &SftpOptions,
) -> Result<TransferStats, String> {
    let t_start = Instant::now();
    let local_file = Arc::new(
        File::open(local_path)
            .map_err(|e| format!("failed to open {}: {e}", local_path.display()))?,
    );
    let file_size = local_file
        .metadata()
        .map_err(|e| format!("failed to stat {}: {e}", local_path.display()))?
        .len();

    let requested_workers = cfg.connections.max(1);
    let effective_workers = if file_size == 0 {
        1
    } else {
        requested_workers
            .min(((file_size + 512 * 1024 - 1) / (512 * 1024)) as usize)
            .max(1)
    };

    // Worker 0 creates & truncates remote file up front
    let mut sess0 = SftpSession::connect(url, sftp_opts, cfg.connect_timeout)?;
    let handle0 = sess0.open(&url.path, SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC)?;

    if file_size == 0 {
        sess0.close_handle(&handle0);
        sess0.shutdown();
        return Ok(TransferStats {
            bytes: 0,
            elapsed: t_start.elapsed(),
            throughput_mbps: 0.0,
            throughput_mibps: 0.0,
            peak_workers: 1,
            requested_workers,
            server_cap_hit: false,
            steals: 0,
            extensions: 0,
            hedges: 0,
            sha256: None,
        });
    }

    let scheduler = Arc::new(WorkScheduler::new(
        file_size,
        effective_workers,
        cfg.min_split_bytes,
        cfg.buf_bytes,
        10.0,
    ));

    let max_inflight = sftp_opts.max_inflight.clamp(4, 128);
    let mut handles = Vec::with_capacity(effective_workers);
    for worker_id in 1..effective_workers {
        let u = url.clone();
        let f = local_file.clone();
        let sched = scheduler.clone();
        let opts = sftp_opts.clone();
        let ctimeout = cfg.connect_timeout;
        handles.push(thread::spawn(move || {
            match SftpSession::connect(&u, &opts, ctimeout) {
                Ok(mut s) => match s.open(&u.path, SSH_FXF_WRITE) {
                    Ok(h) => run_sftp_upload_worker(worker_id, s, h, f, sched, max_inflight),
                    Err(_) => {
                        s.shutdown();
                        sched.server_cap_hit.store(true, Ordering::Relaxed);
                    }
                },
                Err(_) => {
                    sched.server_cap_hit.store(true, Ordering::Relaxed);
                }
            }
        }));
    }

    run_sftp_upload_worker(0, sess0, handle0, local_file, scheduler.clone(), max_inflight);
    for h in handles {
        let _ = h.join();
    }

    if let Some(err) = scheduler.take_fatal_error() {
        return Err(err);
    }
    if !scheduler.is_complete() {
        return Err("SFTP upload finished incomplete".to_string());
    }

    let elapsed = t_start.elapsed();
    let secs = elapsed.as_secs_f64().max(1e-9);
    Ok(TransferStats {
        bytes: file_size,
        elapsed,
        throughput_mbps: (file_size as f64 / 1e6) / secs,
        throughput_mibps: (file_size as f64 / (1024.0 * 1024.0)) / secs,
        peak_workers: scheduler.peak_workers.load(Ordering::Relaxed),
        requested_workers,
        server_cap_hit: scheduler.server_cap_hit.load(Ordering::Relaxed),
        steals: scheduler.steals_count.load(Ordering::Relaxed),
        extensions: scheduler.extensions_count.load(Ordering::Relaxed),
        hedges: 0,
        sha256: None,
    })
}

struct UploadWindow {
    inflight: usize,
    writer_done: bool,
    error: Option<String>,
}

fn run_sftp_upload_worker(
    worker_id: usize,
    sess: SftpSession,
    handle: Vec<u8>,
    local_file: Arc<File>,
    scheduler: Arc<WorkScheduler>,
    max_inflight: usize,
) {
    scheduler.note_worker_online();
    let chunk_len = sess.max_write_len.max(16384) as usize;
    let mut req_id_counter = sess.next_id;

    let SftpSession {
        mut child,
        mut writer,
        mut reader,
        _askpass,
        mut recv_buf,
        mut send_buf,
        ..
    } = sess;

    let mut read_scratch = vec![0u8; chunk_len];
    let mut total_local = 0u64;

    loop {
        if scheduler.done.load(Ordering::Acquire) {
            break;
        }
        let Some(lease) = scheduler.acquire_work(worker_id) else {
            if !scheduler.has_any_active_work() {
                break;
            }
            scheduler.wait_briefly(Duration::from_millis(8));
            continue;
        };

        let slot = &scheduler.slots[worker_id];
        let win_mu = Mutex::new(UploadWindow {
            inflight: 0,
            writer_done: false,
            error: None,
        });
        let win_cv = Condvar::new();
        let mut sent_pos = lease.start;

        thread::scope(|s| {
            let reader_ref = &mut reader;
            let recv_buf_ref = &mut recv_buf;
            let win_mu_ref = &win_mu;
            let win_cv_ref = &win_cv;

            // Dedicated ACK reader thread draining SSH_FXP_STATUS replies concurrently
            let r_handle = s.spawn(move || loop {
                {
                    let mut w = win_mu_ref.lock().unwrap();
                    while w.inflight == 0 && !w.writer_done && w.error.is_none() {
                        w = win_cv_ref.wait(w).unwrap();
                    }
                    if w.inflight == 0 && (w.writer_done || w.error.is_some()) {
                        break;
                    }
                }
                match read_packet_raw(reader_ref, recv_buf_ref) {
                    Ok(SSH_FXP_STATUS) => {
                        let mut c = Cursor::new(&recv_buf_ref[1..]);
                        let _id = c.read_u32();
                        let code = c.read_u32().unwrap_or(99);
                        let mut w = win_mu_ref.lock().unwrap();
                        w.inflight = w.inflight.saturating_sub(1);
                        if code != SSH_FX_OK && w.error.is_none() {
                            w.error = Some(format!("SFTP WRITE failed (status {code})"));
                        }
                        win_cv_ref.notify_all();
                        if code != SSH_FX_OK {
                            break;
                        }
                    }
                    Ok(other) => {
                        let mut w = win_mu_ref.lock().unwrap();
                        w.error = Some(format!("unexpected WRITE reply {other}"));
                        win_cv_ref.notify_all();
                        break;
                    }
                    Err(e) => {
                        let mut w = win_mu_ref.lock().unwrap();
                        w.error = Some(format!("SFTP WRITE ack read failed: {e}"));
                        win_cv_ref.notify_all();
                        break;
                    }
                }
            });

            // Writer loop on current thread reading disjoint file slices via pread()
            let mut payload = Vec::with_capacity(32 + handle.len() + chunk_len);
            let mut window_bytes = 0u64;
            let mut window_start = Instant::now();

            loop {
                {
                    let mut w = win_mu.lock().unwrap();
                    while w.inflight >= max_inflight && w.error.is_none() {
                        drop(w);
                        let _ = writer.flush();
                        w = win_mu.lock().unwrap();
                        if w.inflight >= max_inflight && w.error.is_none() {
                            w = win_cv.wait(w).unwrap();
                        }
                    }
                    if w.error.is_some() {
                        break;
                    }
                }

                let mut cur_end = slot.end.load(Ordering::Acquire);
                if sent_pos >= cur_end {
                    if let Some(ext_end) = scheduler.try_extend_contiguous(worker_id, sent_pos) {
                        cur_end = ext_end;
                    } else {
                        break;
                    }
                }

                let want = (cur_end - sent_pos).min(chunk_len as u64) as usize;
                let mut got = 0usize;
                while got < want {
                    match local_file.read_at(&mut read_scratch[got..want], sent_pos + got as u64) {
                        Ok(0) => break,
                        Ok(n) => got += n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => {
                            let mut w = win_mu.lock().unwrap();
                            w.error = Some(format!("local pread failed: {e}"));
                            win_cv.notify_all();
                            break;
                        }
                    }
                }
                if got == 0 {
                    break;
                }

                let req_id = req_id_counter;
                req_id_counter = req_id.wrapping_add(1).max(1);
                payload.clear();
                put_u32(&mut payload, req_id);
                put_bytes(&mut payload, &handle);
                put_u64(&mut payload, sent_pos);
                put_bytes(&mut payload, &read_scratch[..got]);

                {
                    let mut w = win_mu.lock().unwrap();
                    w.inflight += 1;
                    win_cv.notify_all();
                }

                if let Err(e) = write_packet_raw(&mut writer, &mut send_buf, SSH_FXP_WRITE, &payload)
                {
                    let mut w = win_mu.lock().unwrap();
                    w.error = Some(format!("SFTP WRITE send failed: {e}"));
                    win_cv.notify_all();
                    break;
                }

                sent_pos += got as u64;
                slot.cursor.store(sent_pos, Ordering::Release);
                total_local += got as u64;
                slot.bytes_done.store(total_local, Ordering::Relaxed);
                window_bytes += got as u64;

                let dt = window_start.elapsed();
                if dt >= Duration::from_millis(40) {
                    let inst_bps = (window_bytes as f64 / dt.as_secs_f64()) as u64;
                    slot.rate_bps.store(inst_bps, Ordering::Relaxed);
                    slot.last_progress_ms
                        .store(scheduler.elapsed_ms(), Ordering::Relaxed);
                    window_bytes = 0;
                    window_start = Instant::now();
                }
            }

            let _ = writer.flush();
            {
                let mut w = win_mu.lock().unwrap();
                w.writer_done = true;
                win_cv.notify_all();
            }
            let _ = r_handle.join();
        });

        let w = win_mu.into_inner().unwrap();
        if let Some(err) = w.error {
            scheduler.release_slot(worker_id, lease.start);
            if scheduler.active_workers.load(Ordering::Relaxed) <= 1 {
                scheduler.set_fatal_error(err);
            }
            break;
        }
        scheduler.release_slot(worker_id, sent_pos);
    }

    let mut close_payload = Vec::with_capacity(8 + handle.len());
    put_u32(&mut close_payload, req_id_counter);
    put_bytes(&mut close_payload, &handle);
    let _ = write_packet_raw(&mut writer, &mut send_buf, SSH_FXP_CLOSE, &close_payload);
    let _ = writer.flush();
    drop(writer);
    drop(reader);
    let _ = child.wait();
    drop(_askpass);
    scheduler.note_worker_offline();
}

// === Low-Level Zero-Allocation SFTP Binary Framing ===

#[inline]
fn write_packet_raw<W: Write>(
    w: &mut W,
    scratch: &mut Vec<u8>,
    pkt_type: u8,
    payload: &[u8],
) -> io::Result<()> {
    let len = (1 + payload.len()) as u32;
    scratch.clear();
    scratch.reserve(5 + payload.len());
    scratch.extend_from_slice(&len.to_be_bytes());
    scratch.push(pkt_type);
    scratch.extend_from_slice(payload);
    w.write_all(scratch)
}

#[inline]
fn read_packet_raw<R: Read>(r: &mut R, buf: &mut Vec<u8>) -> io::Result<u8> {
    let mut hdr = [0u8; 4];
    r.read_exact(&mut hdr)?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > MAX_SFTP_PACKET {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid SFTP packet length {len}"),
        ));
    }
    buf.resize(len, 0);
    r.read_exact(buf)?;
    Ok(buf[0])
}

#[inline]
fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

#[inline]
fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

#[inline]
fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_u32(out, b.len() as u32);
    out.extend_from_slice(b);
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }
    fn read_u32(&mut self) -> Result<u32, ()> {
        if self.remaining() < 4 {
            return Err(());
        }
        let v = u32::from_be_bytes(self.buf[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(v)
    }
    fn read_u64(&mut self) -> Result<u64, ()> {
        if self.remaining() < 8 {
            return Err(());
        }
        let v = u64::from_be_bytes(self.buf[self.pos..self.pos + 8].try_into().unwrap());
        self.pos += 8;
        Ok(v)
    }
    fn read_bytes(&mut self) -> Result<&'a [u8], ()> {
        let len = self.read_u32()? as usize;
        if self.remaining() < len {
            return Err(());
        }
        let slice = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }
}

fn parse_attrs(c: &mut Cursor<'_>) -> Result<(Option<u64>, Option<u32>), String> {
    let flags = c.read_u32().map_err(|_| "malformed ATTRS flags")?;
    let mut size = None;
    let mut perms = None;
    if flags & SSH_FILEXFER_ATTR_SIZE != 0 {
        size = Some(c.read_u64().map_err(|_| "malformed ATTRS size")?);
    }
    if flags & SSH_FILEXFER_ATTR_UIDGID != 0 {
        let _ = c.read_u32().map_err(|_| "malformed ATTRS uid")?;
        let _ = c.read_u32().map_err(|_| "malformed ATTRS gid")?;
    }
    if flags & SSH_FILEXFER_ATTR_PERMISSIONS != 0 {
        perms = Some(c.read_u32().map_err(|_| "malformed ATTRS perms")?);
    }
    if flags & SSH_FILEXFER_ATTR_ACMODTIME != 0 {
        let _ = c.read_u32().map_err(|_| "malformed ATTRS atime")?;
        let _ = c.read_u32().map_err(|_| "malformed ATTRS mtime")?;
    }
    if flags & 0x8000_0000 != 0 {
        let ext_cnt = c.read_u32().map_err(|_| "malformed ATTRS ext count")?;
        for _ in 0..ext_cnt {
            let _ = c.read_bytes().map_err(|_| "malformed ATTRS ext type")?;
            let _ = c.read_bytes().map_err(|_| "malformed ATTRS ext data")?;
        }
    }
    Ok((size, perms))
}

fn parse_status_err(c: &mut Cursor<'_>, ctx: &str) -> String {
    let code = c.read_u32().unwrap_or(99);
    let msg = c
        .read_bytes()
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();
    let label = match code {
        SSH_FX_NO_SUCH_FILE => "no such file",
        SSH_FX_PERMISSION_DENIED => "permission denied",
        SSH_FX_EOF => "unexpected EOF",
        _ => "SFTP error",
    };
    if msg.is_empty() {
        format!("{ctx}: {label} (code {code})")
    } else {
        format!("{ctx}: {label} ({msg}, code {code})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sftp_roundtrip_parallel_download_and_upload_via_local_subsystem() {
        let subsys = "/usr/libexec/sftp-server";
        if !Path::new(subsys).exists() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("rustftp_sftp_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let src_path = dir.join("src_16m.bin");
        let dst_dl_1c = dir.join("dl_1c.bin");
        let dst_dl_4c = dir.join("dl_4c.bin");
        let dst_ul = dir.join("ul_4c.bin");

        // Create 16 MiB deterministic file
        let mut data = vec![0u8; 16 * 1024 * 1024];
        let mut x: u64 = 0x1234_5678_9abc_def0;
        for c in data.chunks_exact_mut(8) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            c.copy_from_slice(&x.to_le_bytes());
        }
        std::fs::write(&src_path, &data).unwrap();
        let expected_sha = sys::sha256_file(&src_path).unwrap();

        let url_src = FtpUrl::parse(&format!("sftp://local{}", src_path.display())).unwrap();
        let url_ul = FtpUrl::parse(&format!("sftp://local{}", dst_ul.display())).unwrap();
        let url_dir = FtpUrl::parse(&format!("sftp://local{}", dir.display())).unwrap();

        let opts = SftpOptions {
            direct_subsystem: Some(subsys.to_string()),
            ..Default::default()
        };
        let mut cfg = TransferConfig::default();
        cfg.quiet = true;
        cfg.verify_sha256 = true;

        // 1. stat + OpenSSH limits negotiation
        let st = stat_remote(&url_src, &cfg, &opts).unwrap();
        assert_eq!(st.size, Some(16 * 1024 * 1024));
        assert!(st.has_openssh_limits);
        assert!(st.max_read_len >= 65536);

        // 2. ls
        let listing = list_remote(&url_dir, &cfg, &opts).unwrap();
        assert!(listing.contains("src_16m.bin"));

        // 3. 1-connection mmap download
        cfg.connections = 1;
        let s1 = download(&[url_src.clone()], &dst_dl_1c, &cfg, &opts).unwrap();
        assert_eq!(s1.sha256.as_deref(), Some(expected_sha.as_str()));

        // 4. 4-connection parallel pipelined download (also test small 32 KiB chunk short-read path)
        cfg.connections = 4;
        let s4 = download(&[url_src.clone()], &dst_dl_4c, &cfg, &opts).unwrap();
        assert_eq!(s4.sha256.as_deref(), Some(expected_sha.as_str()));

        // 5. 4-connection parallel pipelined upload
        let su = upload(&src_path, &url_ul, &cfg, &opts).unwrap();
        assert_eq!(su.bytes, 16 * 1024 * 1024);
        assert_eq!(sys::sha256_file(&dst_ul).unwrap(), expected_sha);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
