use std::alloc::{Layout, alloc, dealloc};
use std::fs::File;
use std::io;
use std::net::{SocketAddr, TcpStream};
use std::ops::{Deref, DerefMut};
use std::os::unix::fs::FileExt;
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::ptr::NonNull;
use std::time::Duration;

#[cfg(target_os = "macos")]
mod os {
    pub const AF_INET: i32 = 2;
    pub const AF_INET6: i32 = 30;
    pub const SOCK_STREAM: i32 = 1;
    pub const SOL_SOCKET: i32 = 0xffff;
    pub const SO_SNDBUF: i32 = 0x1001;
    pub const SO_RCVBUF: i32 = 0x1002;
    pub const SO_KEEPALIVE: i32 = 0x0008;
    pub const SO_LINGER: i32 = 0x0080;
    pub const SO_ERROR: i32 = 0x1007;
    pub const F_GETFL: i32 = 3;
    pub const F_SETFL: i32 = 4;
    pub const O_NONBLOCK: i32 = 0x0004;
    pub const EINPROGRESS: i32 = 36;
    pub const POLLOUT: i16 = 0x0004;
    pub const F_NOCACHE: i32 = 48;
    pub const PROT_READ: i32 = 0x01;
    pub const PROT_WRITE: i32 = 0x02;
    pub const MAP_SHARED: i32 = 0x0001;
    pub const MADV_SEQUENTIAL: i32 = 2;

    #[repr(C)]
    pub struct SockAddrIn {
        pub sin_len: u8,
        pub sin_family: u8,
        pub sin_port: u16,
        pub sin_addr: u32,
        pub sin_zero: [u8; 8],
    }

    #[repr(C)]
    pub struct SockAddrIn6 {
        pub sin6_len: u8,
        pub sin6_family: u8,
        pub sin6_port: u16,
        pub sin6_flowinfo: u32,
        pub sin6_addr: [u8; 16],
        pub sin6_scope_id: u32,
    }
}

#[cfg(target_os = "linux")]
mod os {
    pub const AF_INET: i32 = 2;
    pub const AF_INET6: i32 = 10;
    pub const SOCK_STREAM: i32 = 1;
    pub const SOL_SOCKET: i32 = 1;
    pub const SO_SNDBUF: i32 = 7;
    pub const SO_RCVBUF: i32 = 8;
    pub const SO_KEEPALIVE: i32 = 9;
    pub const SO_LINGER: i32 = 13;
    pub const SO_ERROR: i32 = 4;
    pub const F_GETFL: i32 = 3;
    pub const F_SETFL: i32 = 4;
    pub const O_NONBLOCK: i32 = 0x0800;
    pub const EINPROGRESS: i32 = 115;
    pub const POLLOUT: i16 = 0x0004;
    pub const PROT_READ: i32 = 0x01;
    pub const PROT_WRITE: i32 = 0x02;
    pub const MAP_SHARED: i32 = 0x0001;
    pub const MADV_SEQUENTIAL: i32 = 2;

    #[repr(C)]
    pub struct SockAddrIn {
        pub sin_family: u16,
        pub sin_port: u16,
        pub sin_addr: u32,
        pub sin_zero: [u8; 8],
    }

    #[repr(C)]
    pub struct SockAddrIn6 {
        pub sin6_family: u16,
        pub sin6_port: u16,
        pub sin6_flowinfo: u32,
        pub sin6_addr: [u8; 16],
        pub sin6_scope_id: u32,
    }
}

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[repr(C)]
struct Linger {
    l_onoff: i32,
    l_linger: i32,
}

unsafe extern "C" {
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn connect(socket: i32, address: *const core::ffi::c_void, address_len: u32) -> i32;
    fn poll(fds: *mut PollFd, nfds: u32, timeout: i32) -> i32;
    fn close(fd: i32) -> i32;
    fn setsockopt(
        socket: i32,
        level: i32,
        option_name: i32,
        option_value: *const core::ffi::c_void,
        option_len: u32,
    ) -> i32;

    fn getsockopt(
        socket: i32,
        level: i32,
        option_name: i32,
        option_value: *mut core::ffi::c_void,
        option_len: *mut u32,
    ) -> i32;

    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn mmap(
        addr: *mut core::ffi::c_void,
        len: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut core::ffi::c_void;
    fn munmap(addr: *mut core::ffi::c_void, len: usize) -> i32;
    fn madvise(addr: *mut core::ffi::c_void, len: usize, advice: i32) -> i32;
    fn read(fd: i32, buf: *mut core::ffi::c_void, count: usize) -> isize;
}

fn set_sockopt_int(fd: i32, level: i32, opt: i32, val: i32) -> io::Result<()> {
    let rc = unsafe {
        setsockopt(
            fd,
            level,
            opt,
            (&val as *const i32).cast(),
            core::mem::size_of::<i32>() as u32,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn get_sockopt_int(fd: i32, level: i32, opt: i32) -> io::Result<i32> {
    let mut val: i32 = 0;
    let mut len: u32 = core::mem::size_of::<i32>() as u32;
    let rc = unsafe { getsockopt(fd, level, opt, (&mut val as *mut i32).cast(), &mut len) };
    if rc == 0 {
        Ok(val)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Tune control socket for minimum latency (TCP_NODELAY + keepalive).
pub fn tune_control_socket(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let fd = stream.as_raw_fd();
    let _ = set_sockopt_int(fd, os::SOL_SOCKET, os::SO_KEEPALIVE, 1);
}

/// Create a TCP data socket with SO_RCVBUF/SO_SNDBUF configured BEFORE connect()
/// so RFC 7323 TCP Window Scaling is advertised at full capacity on the very first SYN!
pub fn connect_data_socket(
    addr: SocketAddr,
    timeout: Duration,
    target_buf_bytes: usize,
    is_upload: bool,
) -> io::Result<TcpStream> {
    let domain = match addr {
        SocketAddr::V4(_) => os::AF_INET,
        SocketAddr::V6(_) => os::AF_INET6,
    };
    let fd = unsafe { socket(domain, os::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let _ = set_sockopt_int(fd, os::SOL_SOCKET, os::SO_KEEPALIVE, 1);

    // Tune SO_RCVBUF / SO_SNDBUF *before* SYN:
    // - If user passed an explicit target_buf_bytes > 0, apply it.
    // - If target_buf_bytes == 0 (auto): leave OS kernel TCP auto-tuning enabled on WAN links
    //   (avoids disabling macOS doautorcvbuf / Linux tcp_moderate_rcvbuf), while boosting
    //   loopback links to 4 MiB for multi-GB/s throughput from packet #1!
    let effective_buf = if target_buf_bytes > 0 {
        target_buf_bytes
    } else if addr.ip().is_loopback() {
        4 * 1024 * 1024
    } else {
        0
    };
    if effective_buf > 0 {
        let opt = if is_upload {
            os::SO_SNDBUF
        } else {
            os::SO_RCVBUF
        };
        let mut size = effective_buf.min(16 * 1024 * 1024);
        while size >= 256 * 1024 {
            if set_sockopt_int(fd, os::SOL_SOCKET, opt, size as i32).is_ok() {
                break;
            }
            size /= 2;
        }
    }

    // Non-blocking connect with poll() timeout
    let orig_flags = unsafe { fcntl(fd, os::F_GETFL, 0) };
    if orig_flags < 0 {
        let err = io::Error::last_os_error();
        unsafe { close(fd) };
        return Err(err);
    }
    unsafe { fcntl(fd, os::F_SETFL, orig_flags | os::O_NONBLOCK) };

    let rc = match addr {
        SocketAddr::V4(v4) => {
            #[cfg(target_os = "macos")]
            let sa = os::SockAddrIn {
                sin_len: core::mem::size_of::<os::SockAddrIn>() as u8,
                sin_family: os::AF_INET as u8,
                sin_port: v4.port().to_be(),
                sin_addr: u32::from_ne_bytes(v4.ip().octets()),
                sin_zero: [0; 8],
            };
            #[cfg(target_os = "linux")]
            let sa = os::SockAddrIn {
                sin_family: os::AF_INET as u16,
                sin_port: v4.port().to_be(),
                sin_addr: u32::from_ne_bytes(v4.ip().octets()),
                sin_zero: [0; 8],
            };
            unsafe {
                connect(
                    fd,
                    (&sa as *const os::SockAddrIn).cast(),
                    core::mem::size_of::<os::SockAddrIn>() as u32,
                )
            }
        }
        SocketAddr::V6(v6) => {
            #[cfg(target_os = "macos")]
            let sa = os::SockAddrIn6 {
                sin6_len: core::mem::size_of::<os::SockAddrIn6>() as u8,
                sin6_family: os::AF_INET6 as u8,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: v6.ip().octets(),
                sin6_scope_id: v6.scope_id(),
            };
            #[cfg(target_os = "linux")]
            let sa = os::SockAddrIn6 {
                sin6_family: os::AF_INET6 as u16,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: v6.ip().octets(),
                sin6_scope_id: v6.scope_id(),
            };
            unsafe {
                connect(
                    fd,
                    (&sa as *const os::SockAddrIn6).cast(),
                    core::mem::size_of::<os::SockAddrIn6>() as u32,
                )
            }
        }
    };

    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(os::EINPROGRESS) {
            unsafe { close(fd) };
            return Err(err);
        }
        let mut pfd = PollFd {
            fd,
            events: os::POLLOUT,
            revents: 0,
        };
        let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as i32;
        let prc = unsafe { poll(&mut pfd, 1, timeout_ms) };
        if prc <= 0 {
            unsafe { close(fd) };
            return Err(if prc == 0 {
                io::Error::new(io::ErrorKind::TimedOut, "data socket connect timed out")
            } else {
                io::Error::last_os_error()
            });
        }
        let so_err = get_sockopt_int(fd, os::SOL_SOCKET, os::SO_ERROR).unwrap_or(0);
        if so_err != 0 {
            unsafe { close(fd) };
            return Err(io::Error::from_raw_os_error(so_err));
        }
    }

    // Restore blocking mode
    unsafe { fcntl(fd, os::F_SETFL, orig_flags) };
    let stream = unsafe { TcpStream::from_raw_fd(fd) };
    if is_upload {
        let _ = stream.set_nodelay(false);
    }
    Ok(stream)
}

/// Tune data socket for maximum throughput on high-BDP and local links.
/// Steps down SO_RCVBUF / SO_SNDBUF gracefully to find the largest buffer the kernel accepts.
pub fn tune_data_socket(stream: &TcpStream, target_buf_bytes: usize, is_upload: bool) -> usize {
    let fd = stream.as_raw_fd();
    let _ = set_sockopt_int(fd, os::SOL_SOCKET, os::SO_KEEPALIVE, 1);
    if is_upload {
        let _ = stream.set_nodelay(false);
    }

    let opt = if is_upload {
        os::SO_SNDBUF
    } else {
        os::SO_RCVBUF
    };

    if target_buf_bytes > 0 {
        let mut size = target_buf_bytes.min(16 * 1024 * 1024);
        while size >= 256 * 1024 {
            if set_sockopt_int(fd, os::SOL_SOCKET, opt, size as i32).is_ok() {
                break;
            }
            size /= 2;
        }
    }

    get_sockopt_int(fd, os::SOL_SOCKET, opt).unwrap_or(0) as usize
}

/// Configure immediate TCP RST on close so an FTP server stops wasting bandwidth
/// after we finish reading an interior byte range [start, end) where end < file_size.
pub fn set_abortive_close(stream: &TcpStream) {
    let fd = stream.as_raw_fd();
    let linger = Linger {
        l_onoff: 1,
        l_linger: 0,
    };
    unsafe {
        let _ = setsockopt(
            fd,
            os::SOL_SOCKET,
            os::SO_LINGER,
            (&linger as *const Linger).cast(),
            core::mem::size_of::<Linger>() as u32,
        );
    }
}

/// Pre-size output file once up front via ftruncate() to eliminate concurrent inode-resize
/// contention across pwrite() workers without paying APFS F_PREALLOCATE extent-scan latency.
pub fn preallocate_file(file: &File, size: u64) -> io::Result<()> {
    file.set_len(size)
}

pub fn set_nocache(file: &File, enable: bool) {
    #[cfg(target_os = "macos")]
    {
        let flag: i32 = if enable { 1 } else { 0 };
        unsafe {
            let _ = fcntl(file.as_raw_fd(), os::F_NOCACHE, flag);
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (file, enable);
    }
}

/// Zero-copy memory-mapped file sink for single-stream transfers (eliminates intermediate
/// userspace buffer copy and pwrite() syscalls with zero vm_map lock contention).
pub struct MmapSink {
    ptr: *mut u8,
    len: usize,
}

unsafe impl Send for MmapSink {}
unsafe impl Sync for MmapSink {}

impl MmapSink {
    pub fn new(file: &File, size: u64) -> io::Result<Self> {
        if size == 0 || size > usize::MAX as u64 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid mmap size"));
        }
        let len = size as usize;
        let p = unsafe {
            mmap(
                core::ptr::null_mut(),
                len,
                os::PROT_READ | os::PROT_WRITE,
                os::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if p == (-1isize) as *mut core::ffi::c_void || p.is_null() {
            return Err(io::Error::last_os_error());
        }
        unsafe {
            let _ = madvise(p, len, os::MADV_SEQUENTIAL);
        }
        Ok(Self {
            ptr: p.cast::<u8>(),
            len,
        })
    }

    #[inline]
    pub unsafe fn read_from_socket(
        &self,
        stream: &TcpStream,
        offset: u64,
        max_len: usize,
    ) -> io::Result<usize> {
        let off = offset as usize;
        debug_assert!(off + max_len <= self.len);
        loop {
            let n = unsafe {
                read(
                    stream.as_raw_fd(),
                    self.ptr.add(off).cast::<core::ffi::c_void>(),
                    max_len,
                )
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    /// Copy `data` directly into mapped file memory at `[offset .. offset + data.len())`.
    /// Safety: Caller must guarantee non-overlapping writes across threads.
    #[inline]
    pub unsafe fn write_at_unchecked(&self, offset: u64, data: &[u8]) {
        let off = offset as usize;
        debug_assert!(off + data.len() <= self.len);
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr(), self.ptr.add(off), data.len());
        }
    }
}

impl Drop for MmapSink {
    fn drop(&mut self) {
        unsafe {
            let _ = munmap(self.ptr.cast::<core::ffi::c_void>(), self.len);
        }
    }
}

/// Lock-free positional write-all via POSIX pwrite().
#[inline]
pub fn pwrite_all(file: &File, mut buf: &[u8], mut offset: u64) -> io::Result<()> {
    while !buf.is_empty() {
        match file.write_at(buf, offset) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "pwrite returned 0 bytes",
                ));
            }
            Ok(n) => {
                buf = &buf[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Page-aligned (4096-byte) reusable buffer for zero-allocation hot I/O loops.
pub struct AlignedBuf {
    ptr: NonNull<u8>,
    len: usize,
    layout: Layout,
}

impl AlignedBuf {
    pub fn new(len: usize) -> Self {
        let len = len.max(4096);
        let layout = Layout::from_size_align(len, 4096).expect("valid aligned layout");
        let raw = unsafe { alloc(layout) };
        let ptr = NonNull::new(raw).expect("allocation failed");
        Self { ptr, len, layout }
    }
}

impl Deref for AlignedBuf {
    type Target = [u8];
    #[inline]
    fn deref(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

impl DerefMut for AlignedBuf {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl Drop for AlignedBuf {
    fn drop(&mut self) {
        unsafe {
            dealloc(self.ptr.as_ptr(), self.layout);
        }
    }
}

/// Pure-Rust FIPS 180-4 SHA-256 implementation for built-in zero-dependency integrity verification.
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len += data.len() as u64;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: &[u8; 64] = data[..64].try_into().unwrap();
            self.compress(block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    #[inline]
    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[4 * i],
                block[4 * i + 1],
                block[4 * i + 2],
                block[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        let vars = [a, b, c, d, e, f, g, h];
        for i in 0..8 {
            self.state[i] = self.state[i].wrapping_add(vars[i]);
        }
    }

    pub fn finalize_hex(mut self) -> String {
        let bit_len = self.total_len * 8;
        let mut pad = [0u8; 72];
        pad[0] = 0x80;
        let rem = (self.buf_len + 1) % 64;
        let zero_pad = if rem <= 56 { 56 - rem } else { 120 - rem };
        let total_pad = 1 + zero_pad;
        self.update(&pad[..total_pad]);
        self.update(&bit_len.to_be_bytes());
        let mut out = String::with_capacity(64);
        for word in self.state {
            use std::fmt::Write;
            let _ = write!(&mut out, "{word:08x}");
        }
        out
    }
}

pub fn sha256_file(path: &std::path::Path) -> io::Result<String> {
    use std::io::Read;
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = AlignedBuf::new(1024 * 1024);
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize_hex())
}
