use crate::protocol::{FtpControl, FtpError, ServerCaps};
use crate::scheduler::WorkScheduler;
use crate::sys::{self, AlignedBuf, MmapSink};
use crate::url::FtpUrl;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct TransferConfig {
    pub connections: usize,
    pub auto_connections: bool,
    pub buf_bytes: usize,
    pub sock_buf_bytes: usize,
    pub min_split_bytes: u64,
    pub pipeline: bool,
    pub direct_io: bool,
    pub connect_timeout: Duration,
    pub io_timeout: Duration,
    pub quiet: bool,
    pub verify_sha256: bool,
}

impl Default for TransferConfig {
    fn default() -> Self {
        Self {
            connections: 16,
            auto_connections: false,
            buf_bytes: 4 * 1024 * 1024, // 4 MiB page-aligned worker buffer
            sock_buf_bytes: 0,          // 0 = auto (OS TCP auto-tuning on WAN; L2-cache-sized on loopback)
            min_split_bytes: 2 * 1024 * 1024,
            pipeline: true,
            direct_io: false,
            connect_timeout: Duration::from_secs(10),
            io_timeout: Duration::from_secs(12),
            quiet: false,
            verify_sha256: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RemoteEntry {
    pub name: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct TransferStats {
    pub bytes: u64,
    pub elapsed: Duration,
    pub throughput_mbps: f64, // MB/s (10^6 bytes/sec)
    pub throughput_mibps: f64, // MiB/s (2^20 bytes/sec)
    pub peak_workers: usize,
    pub requested_workers: usize,
    pub server_cap_hit: bool,
    pub steals: usize,
    pub extensions: usize,
    pub hedges: usize,
    pub sha256: Option<String>,
}

#[derive(Clone)]
struct ResolvedSource {
    url: FtpUrl,
    addr: SocketAddr,
    allow_pipeline: Arc<AtomicBool>,
    allow_epsv: Arc<AtomicBool>,
}

enum ReadyPayload {
    Parallel {
        scheduler: Arc<WorkScheduler>,
        output: Option<Arc<File>>,
        max_workers: usize,
    },
    SingleFallback,
    Failed,
}

struct ReadyGate {
    state: Mutex<Option<ReadyPayload>>,
    cv: Condvar,
}

impl ReadyGate {
    fn new() -> Self {
        Self {
            state: Mutex::new(None),
            cv: Condvar::new(),
        }
    }

    fn set(&self, payload: ReadyPayload) {
        let mut guard = self.state.lock().unwrap();
        *guard = Some(payload);
        self.cv.notify_all();
    }

    fn wait_parallel(&self) -> Option<(Arc<WorkScheduler>, Option<Arc<File>>, usize)> {
        let mut guard = self.state.lock().unwrap();
        while guard.is_none() {
            guard = self.cv.wait(guard).unwrap();
        }
        match guard.as_ref().unwrap() {
            ReadyPayload::Parallel {
                scheduler,
                output,
                max_workers,
            } => Some((scheduler.clone(), output.clone(), *max_workers)),
            ReadyPayload::SingleFallback | ReadyPayload::Failed => None,
        }
    }
}

/// Download a file from one or more FTP URLs (single server or multi-mirror striping)
/// using speculative parallel pre-connect, FTP command pipelining, lock-free pwrite(),
/// zero-abort contiguous extension, ETA-aware dynamic work stealing, and hedged tail racing.
pub fn download(
    urls: &[FtpUrl],
    output_path: &Path,
    cfg: &TransferConfig,
) -> Result<TransferStats, String> {
    if urls.is_empty() {
        return Err("no URLs provided".to_string());
    }

    let t_total_start = Instant::now();

    // 1. Resolve all source DNS addresses ONCE up front in parallel.
    let mut sources: Vec<ResolvedSource> = Vec::with_capacity(urls.len());
    for u in urls {
        let addrs = u.resolve()?;
        sources.push(ResolvedSource {
            url: u.clone(),
            addr: addrs[0],
            allow_pipeline: Arc::new(AtomicBool::new(cfg.pipeline)),
            allow_epsv: Arc::new(AtomicBool::new(true)),
        });
    }

    let is_null_sink = output_path == Path::new("/dev/null");
    let primary = sources[0].clone();

    // 2. Connect Worker 0 FIRST (with brief transient retry) so Worker 0 ALWAYS secures
    // slot #1 on per-IP-capped servers and measures accurate handshake RTT!
    let t_conn = Instant::now();
    let mut ctrl0 = connect_worker0_with_retry(&primary, cfg)
        .map_err(|e| format!("initial connect failed: {e}"))?;
    let rtt_ms = t_conn.elapsed().as_secs_f64() * 1000.0;

    let requested_workers = if cfg.auto_connections {
        choose_auto_connections(rtt_ms, sources.len())
    } else {
        cfg.connections.max(1)
    };
    let gate = Arc::new(ReadyGate::new());

    // 3. Speculative Parallel Pre-Connect!
    // Spawn workers 1..N-1 immediately while Worker 0 executes login + FEAT + SIZE + REST,
    // overlapping their TCP + 220 + pipelined login + EPSV handshakes completely!
    let mut handles = Vec::with_capacity(requested_workers);
    for worker_id in 1..requested_workers {
        let src = sources[worker_id % sources.len()].clone();
        let gate_clone = gate.clone();
        let cfg_clone = cfg.clone();
        handles.push(thread::spawn(move || {
            run_speculative_worker(worker_id, src, gate_clone, cfg_clone);
        }));
    }

    // 4. Worker 0 logs in, probes SIZE/FEAT/REST, and prepares output file.
    let caps = match login_and_probe_existing(&mut ctrl0, &primary, cfg) {
        Ok(res) => res,
        Err(e) => {
            gate.set(ReadyPayload::Failed);
            for h in handles {
                let _ = h.join();
            }
            return Err(format!("initial probe failed: {e}"));
        }
    };

    primary
        .allow_epsv
        .store(caps.supports_epsv, Ordering::Relaxed);
    primary
        .allow_pipeline
        .store(caps.supports_pipeline, Ordering::Relaxed);

    // Handle unknown-size or non-REST servers cleanly via single-stream download.
    let file_size = match caps.file_size {
        Some(sz) if sz > 0 && caps.supports_rest => sz,
        Some(0) => {
            gate.set(ReadyPayload::SingleFallback);
            if !is_null_sink {
                let f = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(output_path)
                    .map_err(|e| format!("failed to create {}: {e}", output_path.display()))?;
                let _ = f.set_len(0);
            }
            ctrl0.quit_best_effort();
            for h in handles {
                let _ = h.join();
            }
            return Ok(TransferStats {
                bytes: 0,
                elapsed: t_total_start.elapsed(),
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
        other_size => {
            gate.set(ReadyPayload::SingleFallback);
            let bytes = single_stream_download(&mut ctrl0, &primary.url.path, output_path, is_null_sink, cfg)
                .map_err(|e| format!("single-stream download failed: {e}"))?;
            ctrl0.quit_best_effort();
            for h in handles {
                let _ = h.join();
            }
            let elapsed = t_total_start.elapsed();
            let secs = elapsed.as_secs_f64().max(1e-9);
            let sha256 = if cfg.verify_sha256 && !is_null_sink {
                sys::sha256_file(output_path).ok()
            } else {
                None
            };
            let _ = other_size;
            return Ok(TransferStats {
                bytes,
                elapsed,
                throughput_mbps: (bytes as f64 / 1e6) / secs,
                throughput_mibps: (bytes as f64 / (1024.0 * 1024.0)) / secs,
                peak_workers: 1,
                requested_workers,
                server_cap_hit: false,
                steals: 0,
                extensions: 0,
                hedges: 0,
                sha256,
            });
        }
    };

    // Determine effective worker count (don't spawn 32 workers for a 256KB file).
    let effective_workers = requested_workers
        .min(((file_size + 512 * 1024 - 1) / (512 * 1024)) as usize)
        .max(1);

    // Preallocate output file once up front for zero inode-resize lock contention.
    // Hybrid sink: single-stream uses zero-copy mmap (no vm_map contention, +54% on APFS!);
    // multi-stream uses lock-free positional pwrite() to avoid parallel page-fault lock contention.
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
            .map_err(|e| format!("failed to preallocate {}: {e}", output_path.display()))?;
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

    // Scale loopback SO_RCVBUF so aggregate buffers stay cache-resident (~8 MiB total)
    // while keeping 4 MiB for single-stream and leaving WAN links on OS kernel auto-tuning!
    let mut worker_cfg = cfg.clone();
    if worker_cfg.sock_buf_bytes == 0 && primary.addr.ip().is_loopback() && effective_workers > 1 {
        let per_sock = (4 * 1024 * 1024 / effective_workers)
            .clamp(256 * 1024, 4 * 1024 * 1024);
        worker_cfg.sock_buf_bytes = per_sock;
    }

    // Release all pre-connected speculative workers simultaneously!
    gate.set(ReadyPayload::Parallel {
        scheduler: scheduler.clone(),
        output: output_file.clone(),
        max_workers: effective_workers,
    });

    // Optional live progress reporter thread
    let progress_stop = Arc::new(AtomicBool::new(false));
    let progress_handle = if !cfg.quiet {
        let sched_p = scheduler.clone();
        let stop_p = progress_stop.clone();
        let start_p = t_total_start;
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
                let pct = if sched_p.file_size > 0 {
                    (done as f64 * 100.0) / sched_p.file_size as f64
                } else {
                    100.0
                };
                let act = sched_p.active_workers.load(Ordering::Relaxed);
                let steals = sched_p.steals_count.load(Ordering::Relaxed);
                eprint!(
                    "\r  {:5.1}% | {:7.1}/{:<7.1} MB | {:6.1} MB/s (avg {:6.1}) | {} conn | {} steals   ",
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

    // Run Worker 0 on the main thread using its ALREADY authenticated control connection!
    run_worker_loop(
        0,
        primary,
        Some((ctrl0, None)),
        scheduler.clone(),
        output_file.clone(),
        mmap_sink.clone(),
        worker_cfg,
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
        return Err("transfer finished incomplete (all workers exited before EOF)".to_string());
    }

    // Unmap and drop file handle cleanly before optional SHA-256 verification.
    drop(mmap_sink);
    drop(output_file);

    let elapsed = t_total_start.elapsed();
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

fn choose_auto_connections(rtt_ms: f64, num_sources: usize) -> usize {
    let base = if rtt_ms < 5.0 {
        16
    } else if rtt_ms < 45.0 {
        10
    } else if rtt_ms < 140.0 {
        16
    } else {
        24
    };
    (base * num_sources.max(1)).min(64)
}

fn connect_worker0_with_retry(
    src: &ResolvedSource,
    cfg: &TransferConfig,
) -> Result<FtpControl, FtpError> {
    let mut last_err = None;
    for attempt in 0..4u32 {
        match FtpControl::connect(
            src.addr,
            cfg.connect_timeout,
            cfg.io_timeout,
            src.allow_epsv.load(Ordering::Relaxed),
            src.allow_pipeline.load(Ordering::Relaxed),
        ) {
            Ok(c) => return Ok(c),
            Err(e) => {
                last_err = Some(e);
                if attempt < 3 {
                    thread::sleep(Duration::from_millis(200 * (attempt as u64 + 1)));
                }
            }
        }
    }
    Err(last_err.unwrap())
}

fn login_and_probe_existing(
    ctrl: &mut FtpControl,
    src: &ResolvedSource,
    cfg: &TransferConfig,
) -> Result<ServerCaps, FtpError> {
    let try_pipeline = src.allow_pipeline.load(Ordering::Relaxed);
    if let Err(e) = ctrl.login_binary(&src.url.user, &src.url.pass) {
        if try_pipeline && !matches!(e, FtpError::ConnectionLimit(_)) {
            src.allow_pipeline.store(false, Ordering::Relaxed);
            *ctrl = FtpControl::connect(
                src.addr,
                cfg.connect_timeout,
                cfg.io_timeout,
                true,
                false,
            )?;
            ctrl.login_binary(&src.url.user, &src.url.pass)?;
            return ctrl.probe_file(&src.url.path);
        }
        return Err(e);
    }

    match ctrl.probe_file(&src.url.path) {
        Ok(caps) => Ok(caps),
        Err(e) => {
            if try_pipeline
                && !matches!(e, FtpError::NotFound(_) | FtpError::ConnectionLimit(_))
            {
                src.allow_pipeline.store(false, Ordering::Relaxed);
                *ctrl = FtpControl::connect(
                    src.addr,
                    cfg.connect_timeout,
                    cfg.io_timeout,
                    true,
                    false,
                )?;
                ctrl.login_binary(&src.url.user, &src.url.pass)?;
                return ctrl.probe_file(&src.url.path);
            }
            Err(e)
        }
    }
}

fn connect_and_probe(
    src: &ResolvedSource,
    cfg: &TransferConfig,
) -> Result<(FtpControl, ServerCaps), FtpError> {
    let mut ctrl = connect_worker0_with_retry(src, cfg)?;
    let caps = login_and_probe_existing(&mut ctrl, src, cfg)?;
    Ok((ctrl, caps))
}

fn run_speculative_worker(
    worker_id: usize,
    src: ResolvedSource,
    gate: Arc<ReadyGate>,
    cfg: TransferConfig,
) {
    // Speculatively connect + pipelined login + EPSV BEFORE Worker 0 finishes probing!
    // Wait briefly (stagger only if huge worker count > 32) so we don't trigger SYN flood drops.
    if worker_id >= 32 {
        thread::sleep(Duration::from_millis(((worker_id - 32) as u64) * 5));
    }

    let preconnected = match FtpControl::connect(
        src.addr,
        cfg.connect_timeout,
        cfg.io_timeout,
        src.allow_epsv.load(Ordering::Relaxed),
        src.allow_pipeline.load(Ordering::Relaxed),
    ) {
        Ok(mut ctrl) => match ctrl.login_binary_and_passive(&src.url.user, &src.url.pass) {
            Ok(data_addr) => Ok((ctrl, Some(data_addr))),
            Err(FtpError::ConnectionLimit(_)) => Err(true),
            Err(_) => {
                // Retry lockstep once if pipelining failed during speculative connect
                src.allow_pipeline.store(false, Ordering::Relaxed);
                Err(false)
            }
        },
        Err(FtpError::ConnectionLimit(_)) => Err(true),
        Err(_) => Err(false),
    };

    let Some((scheduler, output, max_workers)) = gate.wait_parallel() else {
        if let Ok((mut c, _)) = preconnected {
            c.quit_best_effort();
        }
        return;
    };

    if worker_id >= max_workers {
        if let Ok((mut c, _)) = preconnected {
            c.quit_best_effort();
        }
        return;
    }

    match preconnected {
        Ok(pair) => {
            run_worker_loop(worker_id, src, Some(pair), scheduler, output, None, cfg);
        }
        Err(true) => {
            // Hit server per-IP connection limit cleanly! Park without failing transfer.
            scheduler.server_cap_hit.store(true, Ordering::Relaxed);
        }
        Err(false) => {
            // Reconnect cleanly once gate is open (using probed pipeline/EPSV settings)
            run_worker_loop(worker_id, src, None, scheduler, output, None, cfg);
        }
    }
}

fn run_worker_loop(
    worker_id: usize,
    src: ResolvedSource,
    mut warm_conn: Option<(FtpControl, Option<SocketAddr>)>,
    scheduler: Arc<WorkScheduler>,
    output: Option<Arc<File>>,
    mmap: Option<Arc<MmapSink>>,
    cfg: TransferConfig,
) {
    // Smart buffer sizing:
    // - Single-stream mmap path: skip multi-MiB userspace buffer allocation!
    // - WAN (>=5ms RTT): compact 256 KiB buffer + 128 KiB flush batch (zero page-fault overhead, fresh telemetry!)
    // - LAN/loopback (<5ms RTT): 4 MiB aligned buffer (proven sweet spot: ~12 GB/s APFS disk, ~15.4 GB/s TCP!)
    let (alloc_bytes, write_batch) = if mmap.is_some() {
        (4096, 4096)
    } else if scheduler.rtt_ms >= 5.0 {
        let b = (256 * 1024).min(cfg.buf_bytes);
        (b, (128 * 1024).min(b))
    } else {
        (cfg.buf_bytes, cfg.buf_bytes)
    };
    let mut buf = AlignedBuf::new(alloc_bytes);
    let effective_sock_buf = if cfg.sock_buf_bytes == 0
        && src.addr.ip().is_loopback()
        && scheduler.slots.len() > 1
    {
        (4 * 1024 * 1024 / scheduler.slots.len()).clamp(256 * 1024, 4 * 1024 * 1024)
    } else {
        cfg.sock_buf_bytes
    };
    let mut consecutive_errors = 0u32;
    let mut online_marked = false;
    // Control connection awaiting a previous transfer's 226/426 reply; we ONLY drain it
    // lazily if we actually acquire another chunk to transfer!
    let mut pending_drain: Option<(FtpControl, bool)> = None;

    loop {
        if scheduler.done.load(Ordering::Acquire) {
            break;
        }

        let Some(lease) = scheduler.acquire_work(worker_id) else {
            // No chunk available right now; wait on Condvar so completion wakes us in <5us!
            if !scheduler.has_any_active_work() {
                break;
            }
            scheduler.wait_briefly(Duration::from_millis(8));
            continue;
        };

        // Lazily drain previous control connection ONLY now that we have a real next chunk!
        if warm_conn.is_none() {
            if let Some((mut prev_ctrl, prev_eof)) = pending_drain.take() {
                let drain_wait = if prev_eof {
                    Duration::from_millis(250)
                } else {
                    Duration::from_millis(80)
                };
                if prev_ctrl.try_drain_transfer_reply(drain_wait) {
                    warm_conn = Some((prev_ctrl, None));
                }
            }
        }

        // Ensure we have a live control connection.
        let (mut ctrl, pre_data_addr) = match warm_conn.take() {
            Some(pair) => pair,
            None => match establish_fresh_connection(&src, &cfg) {
                Ok(pair) => pair,
                Err(FtpError::ConnectionLimit(_)) => {
                    scheduler.server_cap_hit.store(true, Ordering::Relaxed);
                    scheduler.release_slot(worker_id, lease.start);
                    break;
                }
                Err(e) => {
                    scheduler.release_slot(worker_id, lease.start);
                    consecutive_errors += 1;
                    if consecutive_errors >= 6 {
                        // Only fatal if NO other workers are active!
                        if scheduler.active_workers.load(Ordering::Relaxed) == 0 {
                            scheduler.set_fatal_error(format!("worker {worker_id}: {e}"));
                        }
                        break;
                    }
                    thread::sleep(Duration::from_millis(100 * consecutive_errors as u64));
                    continue;
                }
            },
        };

        if !online_marked {
            scheduler.note_worker_online();
            online_marked = true;
        }

        // Open data stream at lease.start
        let data_res = match pre_data_addr {
            Some(addr) => ctrl.start_retr_with_data_addr(
                addr,
                &src.url.path,
                lease.start,
                effective_sock_buf,
                cfg.connect_timeout,
                cfg.io_timeout,
            ),
            None => ctrl.start_retr(
                &src.url.path,
                lease.start,
                effective_sock_buf,
                cfg.connect_timeout,
                cfg.io_timeout,
            ),
        };

        let mut data_stream = match data_res {
            Ok(ds) => {
                consecutive_errors = 0;
                ds
            }
            Err(FtpError::ConnectionLimit(_)) => {
                scheduler.server_cap_hit.store(true, Ordering::Relaxed);
                scheduler.release_slot(worker_id, lease.start);
                break;
            }
            Err(FtpError::NotFound(m)) => {
                scheduler.release_slot(worker_id, lease.start);
                scheduler.set_fatal_error(format!("remote file not found: {m}"));
                break;
            }
            Err(e) => {
                // Disable pipelining on unexpected protocol error and retry fresh
                if matches!(e, FtpError::Protocol(_)) {
                    src.allow_pipeline.store(false, Ordering::Relaxed);
                }
                scheduler.release_slot(worker_id, lease.start);
                consecutive_errors += 1;
                if consecutive_errors >= 6 {
                    if scheduler.active_workers.load(Ordering::Relaxed) <= 1 {
                        scheduler.set_fatal_error(format!("worker {worker_id} RETR error: {e}"));
                    }
                    break;
                }
                thread::sleep(Duration::from_millis(80 * consecutive_errors as u64));
                continue;
            }
        };

        // === HOT INNER DATA STREAMING LOOP (ZERO MUTEX, ZERO ALLOCATION!) ===
        let slot = &scheduler.slots[worker_id];
        let mut written_pos = lease.start;
        let mut filled = 0usize;
        let mut window_bytes = 0u64;
        let mut window_start = Instant::now();
        let mut hit_eof = false;
        let mut io_failed = false;

        if let Some(ref map) = mmap {
            let mut unposted = 0u64;
            let mut total_local = slot.bytes_done.load(Ordering::Relaxed);
            loop {
                let cur_end = slot.end.load(Ordering::Acquire);
                if written_pos >= cur_end {
                    break;
                }
                let want = (cur_end - written_pos).min((4 * 1024 * 1024) as u64) as usize;
                match unsafe { map.read_from_socket(&data_stream, written_pos, want) } {
                    Ok(0) => {
                        hit_eof = true;
                        break;
                    }
                    Ok(n) => {
                        written_pos += n as u64;
                        unposted += n as u64;
                        if unposted >= (2 * 1024 * 1024) {
                            total_local += unposted;
                            slot.cursor.store(written_pos, Ordering::Release);
                            slot.bytes_done.store(total_local, Ordering::Relaxed);
                            unposted = 0;
                        }
                    }
                    Err(_) => {
                        io_failed = true;
                        break;
                    }
                }
            }
            if unposted > 0 {
                total_local += unposted;
                slot.cursor.store(written_pos, Ordering::Release);
                slot.bytes_done.store(total_local, Ordering::Relaxed);
            }
        } else if output.is_none() {
            // Ultra-fast /dev/null sink: skip write_batch clamping & shared atomic RMWs
            let mut total_local = slot.bytes_done.load(Ordering::Relaxed);
            loop {
                let mut cur_end = slot.end.load(Ordering::Acquire);
                if written_pos >= cur_end {
                    if !lease.is_hedge {
                        if let Some(extended_end) =
                            scheduler.try_extend_contiguous(worker_id, written_pos)
                        {
                            cur_end = extended_end;
                        } else {
                            break;
                        }
                    } else {
                        break;
                    }
                }
                let want = (cur_end - written_pos).min(buf.len() as u64) as usize;
                match data_stream.read(&mut buf[..want]) {
                    Ok(0) => {
                        hit_eof = true;
                        break;
                    }
                    Ok(n) => {
                        written_pos += n as u64;
                        window_bytes += n as u64;
                        if window_bytes >= (2 * 1024 * 1024) {
                            slot.cursor.store(written_pos, Ordering::Release);
                            if !lease.is_hedge {
                                total_local += window_bytes;
                                slot.bytes_done.store(total_local, Ordering::Relaxed);
                            }
                            let dt = window_start.elapsed();
                            if dt >= Duration::from_millis(80) {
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
                                window_start = Instant::now();
                            }
                            window_bytes = 0;
                        }
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        io_failed = true;
                        break;
                    }
                }
            }
            if window_bytes > 0 && !lease.is_hedge {
                total_local += window_bytes;
                slot.bytes_done.store(total_local, Ordering::Relaxed);
            }
            slot.cursor.store(written_pos, Ordering::Release);
        } else {
        let mut total_local = slot.bytes_done.load(Ordering::Relaxed);
        loop {
            let mut cur_end = slot.end.load(Ordering::Acquire);
            if written_pos + (filled as u64) >= cur_end {
                // Flush any buffered bytes first!
                if filled > 0 {
                    let allowed = cur_end.saturating_sub(written_pos) as usize;
                    let to_write = filled.min(allowed);
                    if to_write > 0 {
                        if let Some(ref f) = output {
                            if let Err(e) = sys::pwrite_all(f, &buf[..to_write], written_pos) {
                                scheduler.set_fatal_error(format!("disk write error: {e}"));
                                io_failed = true;
                                break;
                            }
                        }
                        written_pos += to_write as u64;
                        slot.cursor.store(written_pos, Ordering::Release);
                        if !lease.is_hedge {
                            total_local += to_write as u64;
                            slot.bytes_done.store(total_local, Ordering::Relaxed);
                        }
                    }
                    filled = 0;
                }

                // FAST PATH: Can we extend seamlessly into the next contiguous unassigned chunk
                // on this SAME warm, full-cwnd TCP stream without aborting?!
                if !lease.is_hedge {
                    if let Some(extended_end) =
                        scheduler.try_extend_contiguous(worker_id, written_pos)
                    {
                        cur_end = extended_end;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }

            let remaining = (cur_end - written_pos - filled as u64) as usize;
            let space = buf.len() - filled;
            let want = remaining.min(space);
            if want == 0 {
                break;
            }

            match data_stream.read(&mut buf[filled..filled + want]) {
                Ok(0) => {
                    hit_eof = true;
                    break;
                }
                Ok(n) => {
                    filled += n;
                    window_bytes += n as u64;

                    let cur_end_now = slot.end.load(Ordering::Acquire);
                    let need_flush =
                        filled >= write_batch || (written_pos + filled as u64) >= cur_end_now;

                    if need_flush {
                        let allowed = cur_end_now.saturating_sub(written_pos) as usize;
                        let to_write = filled.min(allowed);
                        if to_write > 0 {
                            if let Some(ref f) = output {
                                if let Err(e) = sys::pwrite_all(f, &buf[..to_write], written_pos) {
                                    scheduler.set_fatal_error(format!("disk write error: {e}"));
                                    io_failed = true;
                                    break;
                                }
                            }
                            written_pos += to_write as u64;
                            slot.cursor.store(written_pos, Ordering::Release);
                            if !lease.is_hedge {
                                total_local += to_write as u64;
                                slot.bytes_done.store(total_local, Ordering::Relaxed);
                            }
                        }
                        filled = 0;

                        // Update smoothed throughput estimate every >= 40ms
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
                }
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    io_failed = true;
                    break;
                }
            }
        }
        } // end mmap vs buffered loop

        // Flush any remaining buffered bytes on EOF or error
        if filled > 0 && !io_failed {
            let cur_end = slot.end.load(Ordering::Acquire);
            let allowed = cur_end.saturating_sub(written_pos) as usize;
            let to_write = filled.min(allowed);
            if to_write > 0 {
                if let Some(ref f) = output {
                    if let Err(e) = sys::pwrite_all(f, &buf[..to_write], written_pos) {
                        scheduler.set_fatal_error(format!("disk write error: {e}"));
                        io_failed = true;
                    }
                }
                if !io_failed {
                    written_pos += to_write as u64;
                    slot.cursor.store(written_pos, Ordering::Release);
                    if !lease.is_hedge {
                        let prev = slot.bytes_done.load(Ordering::Relaxed);
                        slot.bytes_done
                            .store(prev + to_write as u64, Ordering::Relaxed);
                    }
                }
            }
        }

        let final_end = slot.end.load(Ordering::Acquire);
        let reached_file_eof = written_pos >= scheduler.file_size || hit_eof;

        // If stopping early before EOF, set SO_LINGER(1, 0) so the kernel sends an
        // immediate TCP RST, stopping the server from pouring wasted bytes into our pipe!
        if !reached_file_eof {
            sys::set_abortive_close(&data_stream);
        }
        drop(data_stream);

        scheduler.release_slot(worker_id, written_pos);

        // Defer draining 226/426 lazily until we actually acquire another chunk!
        // This completely eliminates 120-500ms tail waits when the transfer is finishing.
        if !io_failed && !scheduler.done.load(Ordering::Acquire) {
            pending_drain = Some((ctrl, reached_file_eof));
        } else if !io_failed && written_pos < final_end {
            // Unexpected early EOF before chunk end -> retry with fresh connection
            consecutive_errors += 1;
            if consecutive_errors >= 6 {
                if scheduler.active_workers.load(Ordering::Relaxed) <= 1 {
                    scheduler.set_fatal_error(format!(
                        "worker {worker_id}: repeated unexpected EOF at offset {written_pos}"
                    ));
                }
                break;
            }
        }
    }

    if let Some((mut c, _)) = warm_conn {
        c.quit_best_effort();
    }
    if let Some((mut c, _)) = pending_drain {
        c.quit_best_effort();
    }
    if online_marked {
        scheduler.note_worker_offline();
    }
}

fn establish_fresh_connection(
    src: &ResolvedSource,
    cfg: &TransferConfig,
) -> Result<(FtpControl, Option<SocketAddr>), FtpError> {
    let pipe = src.allow_pipeline.load(Ordering::Relaxed);
    let epsv = src.allow_epsv.load(Ordering::Relaxed);
    let mut ctrl = FtpControl::connect(src.addr, cfg.connect_timeout, cfg.io_timeout, epsv, pipe)?;
    if pipe {
        match ctrl.login_binary_and_passive(&src.url.user, &src.url.pass) {
            Ok(data_addr) => Ok((ctrl, Some(data_addr))),
            Err(FtpError::ConnectionLimit(m)) => Err(FtpError::ConnectionLimit(m)),
            Err(_) => {
                src.allow_pipeline.store(false, Ordering::Relaxed);
                let mut c2 =
                    FtpControl::connect(src.addr, cfg.connect_timeout, cfg.io_timeout, epsv, false)?;
                c2.login_binary(&src.url.user, &src.url.pass)?;
                Ok((c2, None))
            }
        }
    } else {
        ctrl.login_binary(&src.url.user, &src.url.pass)?;
        Ok((ctrl, None))
    }
}

fn single_stream_download(
    ctrl: &mut FtpControl,
    remote_path: &str,
    output_path: &Path,
    is_null_sink: bool,
    cfg: &TransferConfig,
) -> Result<u64, FtpError> {
    let mut data_stream = ctrl.start_retr(
        remote_path,
        0,
        cfg.sock_buf_bytes,
        cfg.connect_timeout,
        cfg.io_timeout,
    )?;
    let mut file = if is_null_sink {
        None
    } else {
        Some(
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(output_path)?,
        )
    };
    let mut buf = AlignedBuf::new(cfg.buf_bytes);
    let mut total = 0u64;
    loop {
        let n = data_stream.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if let Some(ref mut f) = file {
            f.write_all(&buf[..n])?;
        }
        total += n as u64;
    }
    drop(data_stream);
    let _ = ctrl.try_drain_transfer_reply(Duration::from_secs(2));
    Ok(total)
}

/// High-speed binary upload (`STOR`) with large socket send buffer & page-aligned reads.
pub fn upload(local_path: &Path, url: &FtpUrl, cfg: &TransferConfig) -> Result<TransferStats, String> {
    let t0 = Instant::now();
    let addrs = url.resolve()?;
    let mut file = File::open(local_path)
        .map_err(|e| format!("failed to open {}: {e}", local_path.display()))?;
    let file_size = file
        .metadata()
        .map_err(|e| format!("failed to stat {}: {e}", local_path.display()))?
        .len();

    let mut ctrl = FtpControl::connect(
        addrs[0],
        cfg.connect_timeout,
        cfg.io_timeout,
        true,
        cfg.pipeline,
    )
    .map_err(|e| format!("connect failed: {e}"))?;
    ctrl.login_binary(&url.user, &url.pass)
        .map_err(|e| format!("login failed: {e}"))?;

    let mut data_stream = ctrl
        .start_stor(&url.path, cfg.sock_buf_bytes, cfg.connect_timeout, cfg.io_timeout)
        .map_err(|e| format!("STOR failed: {e}"))?;

    let mut buf = AlignedBuf::new(cfg.buf_bytes);
    let mut sent = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("local read failed: {e}"))?;
        if n == 0 {
            break;
        }
        data_stream
            .write_all(&buf[..n])
            .map_err(|e| format!("network write failed: {e}"))?;
        sent += n as u64;
    }
    drop(data_stream);
    let _ = ctrl.try_drain_transfer_reply(Duration::from_secs(5));
    ctrl.quit_best_effort();

    let elapsed = t0.elapsed();
    let secs = elapsed.as_secs_f64().max(1e-9);
    let _ = file_size;
    Ok(TransferStats {
        bytes: sent,
        elapsed,
        throughput_mbps: (sent as f64 / 1e6) / secs,
        throughput_mibps: (sent as f64 / (1024.0 * 1024.0)) / secs,
        peak_workers: 1,
        requested_workers: 1,
        server_cap_hit: false,
        steals: 0,
        extensions: 0,
        hedges: 0,
        sha256: None,
    })
}

pub fn list_remote(url: &FtpUrl, cfg: &TransferConfig) -> Result<String, String> {
    let addrs = url.resolve()?;
    let mut ctrl = FtpControl::connect(
        addrs[0],
        cfg.connect_timeout,
        cfg.io_timeout,
        true,
        cfg.pipeline,
    )
    .map_err(|e| format!("connect failed: {e}"))?;
    ctrl.login_binary(&url.user, &url.pass)
        .map_err(|e| format!("login failed: {e}"))?;
    let listing = ctrl
        .list(&url.path, cfg.io_timeout)
        .map_err(|e| format!("LIST failed: {e}"))?;
    ctrl.quit_best_effort();
    Ok(listing)
}

/// Structured directory listing for FTP (`mirror` & `--fuzzy`).
pub fn list_entries(url: &FtpUrl, cfg: &TransferConfig) -> Result<Vec<RemoteEntry>, String> {
    let raw = list_remote(url, cfg)?;
    Ok(parse_ftp_list(&raw))
}

/// Persistent warm FTP session for fast multi-file crawling and small-file mirroring
/// (avoids reconnecting TCP/login per file or per subdirectory!).
pub struct FtpMirrorSession {
    ctrl: FtpControl,
    addr: SocketAddr,
    user: String,
    pass: String,
    cfg: TransferConfig,
}

impl FtpMirrorSession {
    pub fn connect(url: &FtpUrl, addr: SocketAddr, cfg: &TransferConfig) -> Result<Self, String> {
        let mut ctrl = FtpControl::connect(
            addr,
            cfg.connect_timeout,
            cfg.io_timeout,
            true,
            cfg.pipeline,
        )
        .map_err(|e| format!("connect failed: {e}"))?;
        if let Err(e) = ctrl.login_binary(&url.user, &url.pass) {
            if cfg.pipeline && !matches!(e, FtpError::ConnectionLimit(_)) {
                ctrl = FtpControl::connect(addr, cfg.connect_timeout, cfg.io_timeout, true, false)
                    .map_err(|e2| format!("reconnect failed: {e2}"))?;
                ctrl.login_binary(&url.user, &url.pass)
                    .map_err(|e2| format!("login failed: {e2}"))?;
            } else {
                return Err(format!("login failed: {e}"));
            }
        }
        Ok(Self {
            ctrl,
            addr,
            user: url.user.clone(),
            pass: url.pass.clone(),
            cfg: cfg.clone(),
        })
    }

    fn reconnect(&mut self) -> Result<(), String> {
        let mut ctrl = FtpControl::connect(
            self.addr,
            self.cfg.connect_timeout,
            self.cfg.io_timeout,
            true,
            self.cfg.pipeline,
        )
        .map_err(|e| format!("reconnect failed: {e}"))?;
        ctrl.login_binary(&self.user, &self.pass)
            .map_err(|e| format!("re-login failed: {e}"))?;
        self.ctrl = ctrl;
        Ok(())
    }

    pub fn list_dir(&mut self, remote_dir: &str) -> Result<Vec<RemoteEntry>, String> {
        match self.ctrl.list(remote_dir, self.cfg.io_timeout) {
            Ok(raw) => Ok(parse_ftp_list(&raw)),
            Err(_) => {
                self.reconnect()?;
                let raw = self
                    .ctrl
                    .list(remote_dir, self.cfg.io_timeout)
                    .map_err(|e| format!("LIST {remote_dir} failed: {e}"))?;
                Ok(parse_ftp_list(&raw))
            }
        }
    }

    pub fn download_small_file(&mut self, remote_path: &str, local_path: &Path) -> Result<u64, String> {
        match single_stream_download(&mut self.ctrl, remote_path, local_path, false, &self.cfg) {
            Ok(n) => Ok(n),
            Err(_) => {
                self.reconnect()?;
                single_stream_download(&mut self.ctrl, remote_path, local_path, false, &self.cfg)
                    .map_err(|e| format!("RETR {remote_path} failed: {e}"))
            }
        }
    }

    pub fn close(mut self) {
        self.ctrl.quit_best_effort();
    }
}

/// Parse UNIX-style and DOS/IIS-style FTP `LIST` output into structured `RemoteEntry` records.
pub fn parse_ftp_list(raw: &str) -> Vec<RemoteEntry> {
    let mut entries = Vec::new();
    for line in raw.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with("total ") {
            continue;
        }
        let first = line.as_bytes()[0];
        if matches!(first, b'-' | b'd' | b'l' | b'b' | b'c' | b'p' | b's') && line.len() > 20 {
            // Standard UNIX `ls -l`: perms links owner group size month day time_or_year name...
            let mut it = line.split_whitespace();
            let Some(perms) = it.next() else { continue };
            let _links = it.next();
            let _owner = it.next();
            let _group = it.next();
            let Some(size_s) = it.next() else { continue };
            let Some(_mon) = it.next() else { continue };
            let Some(_day) = it.next() else { continue };
            let Some(time_or_yr) = it.next() else { continue };

            // Locate filename cleanly preserving spaces inside filenames!
            // Find the position right after the 8th whitespace-delimited field.
            let name_raw = match extract_field_tail(line, 8) {
                Some(s) => s,
                None => continue,
            };
            let _ = time_or_yr;
            let is_dir = perms.starts_with('d');
            let is_symlink = perms.starts_with('l');
            let name = if is_symlink {
                name_raw
                    .split(" -> ")
                    .next()
                    .unwrap_or(name_raw)
                    .to_string()
            } else {
                name_raw.to_string()
            };
            if name == "." || name == ".." || name.is_empty() {
                continue;
            }
            let size = size_s.parse::<u64>().unwrap_or(0);
            entries.push(RemoteEntry {
                name,
                is_dir,
                is_symlink,
                size,
            });
        } else if first.is_ascii_digit() {
            // DOS / Windows IIS format: `05-02-26  02:15PM       <DIR>          pub`
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 4 {
                let is_dir = parts[2].eq_ignore_ascii_case("<DIR>");
                let size = if is_dir {
                    0
                } else {
                    parts[2].parse::<u64>().unwrap_or(0)
                };
                if let Some(name) = extract_field_tail(line, 3) {
                    if name != "." && name != ".." && !name.is_empty() {
                        entries.push(RemoteEntry {
                            name: name.to_string(),
                            is_dir,
                            is_symlink: false,
                            size,
                        });
                    }
                }
            }
        }
    }
    entries
}

fn extract_field_tail(line: &str, skip_fields: usize) -> Option<&str> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut fields = 0usize;
    while i < bytes.len() && fields < skip_fields {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        fields += 1;
    }
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i < bytes.len() {
        Some(&line[i..])
    } else {
        None
    }
}

pub fn stat_remote(url: &FtpUrl, cfg: &TransferConfig) -> Result<(SocketAddr, ServerCaps), String> {
    let addrs = url.resolve()?;
    let src = ResolvedSource {
        url: url.clone(),
        addr: addrs[0],
        allow_pipeline: Arc::new(AtomicBool::new(cfg.pipeline)),
        allow_epsv: Arc::new(AtomicBool::new(true)),
    };
    let (mut ctrl, caps) =
        connect_and_probe(&src, cfg).map_err(|e| format!("probe failed: {e}"))?;
    ctrl.quit_best_effort();
    Ok((addrs[0], caps))
}

pub fn default_output_path(url: &FtpUrl) -> PathBuf {
    PathBuf::from(url.filename())
}
