mod engine;
mod fuzzy;
mod keychain;
mod mirror;
mod protocol;
mod scheduler;
mod server;
mod sftp;
mod sys;
mod url;

use crate::engine::{TransferConfig, TransferStats};
use crate::mirror::MirrorConfig;
use crate::server::{BenchFtpServer, WanSimConfig};
use crate::sftp::SftpOptions;
use crate::url::FtpUrl;
use std::collections::HashMap;
use std::env;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{self, Command};
use std::time::{Duration, Instant};

fn print_usage() {
    eprintln!(
        r#"rustftp — Ultra-high-performance parallel pipelined FTP & SFTP transfer engine

USAGE:
  rustftp get <ftp|sftp-url> [extra-mirror-urls...] [OPTIONS]
  rustftp mirror <ftp|sftp-url> [local-dir] [OPTIONS]
  rustftp put <local-file> <ftp|sftp-url> [OPTIONS]
  rustftp ls <ftp|sftp-url> [OPTIONS]
  rustftp stat <ftp|sftp-url> [OPTIONS]
  rustftp auth <set|get|delete> <ftp|sftp://[user@]host[:port]> [--password-stdin] [--reveal]
  rustftp serve [root-dir] [--port <port>] [--mem-file <name:size_mb>]...
  rustftp bench <ftp|sftp-url> [--connections <list>] [--runs <n>] [--null-sink] [--verify]

OPTIONS (get / mirror / put):
  -o, --output <path>       Output file or directory path (use /dev/null for pure network test)
  -n, --connections <N>     Parallel connections (default: 16; works for FTP get & SFTP get/put)
  --auto                    Auto-select optimal concurrency from measured RTT & mirrors
  -f, --fuzzy               Fuzzy-match the target filename (get) or directory name (mirror)
  -m, --match <query>       Fuzzy-match files inside remote directory (get & mirror)
  --top <K>                 Download top K fuzzy matches (get with -f / -m; default: 1)
  --all                     Download all fuzzy matches (get with -f / -m)
  -j, --parallel-files <J>  Concurrent small-file sessions during mirror (default: 6)
  --max-depth <D>           Max directory recursion depth during mirror (0 = top dir only)
  --overwrite               Re-download existing files even when size matches (mirror)
  --dry-run                 Preview matched files without downloading (get -f/-m & mirror)
  --buf-kb <KB>             Per-worker aligned buffer size in KiB (default: 4096)
  --sock-buf-kb <KB>        TCP SO_RCVBUF/SO_SNDBUF in KiB (default: 0 = OS auto on WAN, 4096/N on loopback)
  --min-chunk-kb <KB>       Minimum split size for work-stealing in KiB (default: 2048)
  --timeout <secs>          I/O timeout in seconds (default: 12)
  --no-pipeline             Disable FTP command pipelining
  --direct-io               Enable OS cache bypass (F_NOCACHE on macOS)
  --verify                  Compute & print SHA-256 of downloaded file
  -q, --quiet               Suppress live progress output
  --json                    Print machine-readable JSON stats

SFTP & MACOS KEYCHAIN OPTIONS:
  -i, --identity <path>     SSH private key path (passed to ssh -i)
  --ssh-opt <Key=Value>     Extra ssh -o option (repeatable)
  --sftp-chunk-kb <KB>      Override SFTP read/write packet size in KiB (auto via limits@openssh.com)
  --sftp-inflight <N>       Max pipelined SFTP requests in flight per connection (default: 64)
  --sftp-server <path>      Direct local sftp-server binary (bypasses ssh for local testing)
  --keychain                Force macOS Keychain credential lookup even without user@ in URL
  --no-keychain             Disable automatic macOS Keychain password & SSH key lookup
  --save-keychain           Save URL credentials to macOS Keychain after successful transfer
"#
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_usage();
        return;
    }

    let res = match args[0].as_str() {
        "get" => cmd_get(&args[1..]),
        "mirror" => cmd_mirror(&args[1..]),
        "put" => cmd_put(&args[1..]),
        "ls" => cmd_ls(&args[1..]),
        "stat" => cmd_stat(&args[1..]),
        "auth" => cmd_auth(&args[1..]),
        "serve" => cmd_serve(&args[1..]),
        "bench" => cmd_bench(&args[1..]),
        "bench-local" => cmd_bench_local(&args[1..]),
        "bench-suite" => cmd_bench_suite(&args[1..]),
        other if other.starts_with("ftp://") || other.starts_with("sftp://") => cmd_get(&args),
        other => Err(format!("unknown subcommand: {other}")),
    };

    if let Err(e) = res {
        eprintln!("error: {e}");
        process::exit(1);
    }
}

fn cmd_get(args: &[String]) -> Result<(), String> {
    let mut cfg = TransferConfig::default();
    let mut sftp_opts = SftpOptions::default();
    let mut raw_urls: Vec<String> = Vec::new();
    let mut output: Option<PathBuf> = None;
    let mut json_out = false;
    let mut fuzzy_mode = false;
    let mut match_query: Option<String> = None;
    let mut top_k: usize = 1;
    let mut fetch_all = false;
    let mut dry_run = false;
    let mut keychain_enabled = true;
    let mut force_keychain = false;
    let mut save_keychain = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--output" => {
                i += 1;
                output = Some(PathBuf::from(args.get(i).ok_or("missing -o value")?));
            }
            "-n" | "--connections" => {
                i += 1;
                cfg.connections = args
                    .get(i)
                    .ok_or("missing -n value")?
                    .parse()
                    .map_err(|_| "invalid -n value")?;
                cfg.auto_connections = false;
            }
            "--auto" => cfg.auto_connections = true,
            "-f" | "--fuzzy" => fuzzy_mode = true,
            "-m" | "--match" => {
                i += 1;
                match_query = Some(args.get(i).ok_or("missing -m/--match value")?.clone());
                fuzzy_mode = true;
            }
            "--top" => {
                i += 1;
                top_k = args
                    .get(i)
                    .ok_or("missing --top value")?
                    .parse()
                    .map_err(|_| "invalid --top value")?;
            }
            "--all" => fetch_all = true,
            "--dry-run" => dry_run = true,
            "--buf-kb" => {
                i += 1;
                let kb: usize = args
                    .get(i)
                    .ok_or("missing --buf-kb value")?
                    .parse()
                    .map_err(|_| "invalid --buf-kb")?;
                cfg.buf_bytes = kb * 1024;
            }
            "--sock-buf-kb" => {
                i += 1;
                let kb: usize = args
                    .get(i)
                    .ok_or("missing --sock-buf-kb value")?
                    .parse()
                    .map_err(|_| "invalid --sock-buf-kb")?;
                cfg.sock_buf_bytes = kb * 1024;
            }
            "--min-chunk-kb" => {
                i += 1;
                let kb: u64 = args
                    .get(i)
                    .ok_or("missing --min-chunk-kb value")?
                    .parse()
                    .map_err(|_| "invalid --min-chunk-kb")?;
                cfg.min_split_bytes = kb * 1024;
            }
            "--timeout" => {
                i += 1;
                let s: u64 = args
                    .get(i)
                    .ok_or("missing --timeout value")?
                    .parse()
                    .map_err(|_| "invalid --timeout")?;
                cfg.io_timeout = Duration::from_secs(s);
            }
            "-i" | "--identity" => {
                i += 1;
                sftp_opts.identity = Some(args.get(i).ok_or("missing -i value")?.clone());
            }
            "--ssh-opt" => {
                i += 1;
                sftp_opts
                    .ssh_opts
                    .push(args.get(i).ok_or("missing --ssh-opt value")?.clone());
            }
            "--sftp-chunk-kb" => {
                i += 1;
                let kb: u32 = args
                    .get(i)
                    .ok_or("missing --sftp-chunk-kb")?
                    .parse()
                    .map_err(|_| "invalid --sftp-chunk-kb")?;
                sftp_opts.chunk_bytes = Some(kb * 1024);
            }
            "--sftp-inflight" => {
                i += 1;
                sftp_opts.max_inflight = args
                    .get(i)
                    .ok_or("missing --sftp-inflight")?
                    .parse()
                    .map_err(|_| "invalid --sftp-inflight")?;
            }
            "--sftp-server" => {
                i += 1;
                sftp_opts.direct_subsystem =
                    Some(args.get(i).ok_or("missing --sftp-server")?.clone());
            }
            "--keychain" => {
                keychain_enabled = true;
                force_keychain = true;
                sftp_opts.use_keychain = true;
            }
            "--no-keychain" => {
                keychain_enabled = false;
                force_keychain = false;
                sftp_opts.use_keychain = false;
            }
            "--save-keychain" => save_keychain = true,
            "--no-pipeline" => cfg.pipeline = false,
            "--direct-io" => cfg.direct_io = true,
            "--verify" => cfg.verify_sha256 = true,
            "-q" | "--quiet" => cfg.quiet = true,
            "--json" => {
                json_out = true;
                cfg.quiet = true;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option: {flag}"));
            }
            u => raw_urls.push(u.to_string()),
        }
        i += 1;
    }

    if raw_urls.is_empty() {
        return Err("missing <ftp|sftp-url>".to_string());
    }
    let mut urls: Vec<FtpUrl> = raw_urls
        .iter()
        .map(|s| FtpUrl::parse(s))
        .collect::<Result<_, _>>()?;

    for u in &mut urls {
        keychain::resolve_url_credentials(u, keychain_enabled, force_keychain);
    }

    if urls[0].is_sftp() && urls.iter().any(|u| !u.is_sftp()) {
        return Err("cannot mix ftp:// and sftp:// mirrors in a single transfer".to_string());
    }

    // Fuzzy get mode: resolve remote filename(s) in parent directory via fuzzy matching!
    if fuzzy_mode {
        let (query, mut cands) = mirror::resolve_fuzzy_candidates(
            &urls[0],
            match_query.as_deref(),
            false,
            &cfg,
            &sftp_opts,
        )?;
        if cands.is_empty() {
            return Err(format!("no remote files fuzzy-matched '{query}'"));
        }
        let limit = if fetch_all { cands.len() } else { top_k.max(1) };
        cands.truncate(limit);

        if dry_run {
            println!("Fuzzy matches for '{query}':");
            for (idx, c) in cands.iter().enumerate() {
                println!(
                    "  #{:<2} [score {:5}] {:9.2} MB  {}",
                    idx + 1,
                    c.score,
                    c.entry.size as f64 / 1e6,
                    c.url
                );
            }
            return Ok(());
        }

        let multi = cands.len() > 1;
        for c in cands {
            if !cfg.quiet && !json_out {
                eprintln!(
                    "Fuzzy matched '{query}' -> {} ({:.2} MB, score {})",
                    c.entry.name,
                    c.entry.size as f64 / 1e6,
                    c.score
                );
            }
            let out_path = if multi {
                let base_dir = output.clone().unwrap_or_else(|| PathBuf::from("."));
                let _ = std::fs::create_dir_all(&base_dir);
                base_dir.join(&c.entry.name)
            } else {
                output
                    .clone()
                    .unwrap_or_else(|| engine::default_output_path(&c.url))
            };
            let stats = if c.url.is_sftp() {
                sftp::download(&[c.url], &out_path, &cfg, &sftp_opts)?
            } else {
                engine::download(&[c.url], &out_path, &cfg)?
            };
            if json_out {
                print_stats_json(&stats);
            } else {
                print_stats_human("Downloaded", &stats, &out_path);
            }
        }
        return Ok(());
    }

    let out_path = output.unwrap_or_else(|| engine::default_output_path(&urls[0]));
    let res = if urls[0].is_sftp() {
        sftp::download(&urls, &out_path, &cfg, &sftp_opts)
    } else {
        engine::download(&urls, &out_path, &cfg)
    };

    match res {
        Ok(stats) => {
            if save_keychain && urls[0].has_explicit_pass {
                let _ = keychain::store_password(&urls[0], &urls[0].user, &urls[0].pass);
            }
            if json_out {
                print_stats_json(&stats);
            } else {
                print_stats_human("Downloaded", &stats, &out_path);
            }
            Ok(())
        }
        Err(e) => {
            // Helpful fuzzy suggestions when an exact path returns NotFound
            let lower = e.to_ascii_lowercase();
            if lower.contains("not found") || lower.contains("no such file") || lower.contains("550") {
                let suggestions = mirror::suggest_similar(&urls[0], &cfg, &sftp_opts);
                if !suggestions.is_empty() {
                    eprintln!("Did you mean (pass -f / --fuzzy to auto-select):");
                    for s in suggestions {
                        eprintln!(
                            "  - {} ({:.2} MB, score {})",
                            s.url,
                            s.entry.size as f64 / 1e6,
                            s.score
                        );
                    }
                }
            }
            Err(e)
        }
    }
}

fn cmd_mirror(args: &[String]) -> Result<(), String> {
    let mut cfg = TransferConfig::default();
    let mut sftp_opts = SftpOptions::default();
    let mut mcfg = MirrorConfig::default();
    let mut pos: Vec<String> = Vec::new();
    let mut output: Option<PathBuf> = None;
    let mut fuzzy_dir = false;
    let mut keychain_enabled = true;
    let mut force_keychain = false;
    let mut save_keychain = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--output" => {
                i += 1;
                output = Some(PathBuf::from(args.get(i).ok_or("missing -o value")?));
            }
            "-n" | "--connections" => {
                i += 1;
                cfg.connections = args
                    .get(i)
                    .ok_or("missing -n value")?
                    .parse()
                    .map_err(|_| "invalid -n value")?;
                cfg.auto_connections = false;
            }
            "--auto" => cfg.auto_connections = true,
            "-j" | "--parallel-files" => {
                i += 1;
                mcfg.parallel_files = args
                    .get(i)
                    .ok_or("missing -j value")?
                    .parse()
                    .map_err(|_| "invalid -j value")?;
            }
            "--max-depth" => {
                i += 1;
                mcfg.max_depth = Some(
                    args.get(i)
                        .ok_or("missing --max-depth value")?
                        .parse()
                        .map_err(|_| "invalid --max-depth")?,
                );
            }
            "-f" | "--fuzzy" => fuzzy_dir = true,
            "-m" | "--match" => {
                i += 1;
                mcfg.fuzzy_filter = Some(args.get(i).ok_or("missing -m/--match value")?.clone());
            }
            "--overwrite" => mcfg.overwrite = true,
            "--dry-run" => mcfg.dry_run = true,
            "--timeout" => {
                i += 1;
                let s: u64 = args
                    .get(i)
                    .ok_or("missing --timeout value")?
                    .parse()
                    .map_err(|_| "invalid --timeout")?;
                cfg.io_timeout = Duration::from_secs(s);
            }
            "-i" | "--identity" => {
                i += 1;
                sftp_opts.identity = Some(args.get(i).ok_or("missing -i value")?.clone());
            }
            "--ssh-opt" => {
                i += 1;
                sftp_opts
                    .ssh_opts
                    .push(args.get(i).ok_or("missing --ssh-opt value")?.clone());
            }
            "--sftp-chunk-kb" => {
                i += 1;
                let kb: u32 = args
                    .get(i)
                    .ok_or("missing --sftp-chunk-kb")?
                    .parse()
                    .map_err(|_| "invalid --sftp-chunk-kb")?;
                sftp_opts.chunk_bytes = Some(kb * 1024);
            }
            "--sftp-inflight" => {
                i += 1;
                sftp_opts.max_inflight = args
                    .get(i)
                    .ok_or("missing --sftp-inflight")?
                    .parse()
                    .map_err(|_| "invalid --sftp-inflight")?;
            }
            "--sftp-server" => {
                i += 1;
                sftp_opts.direct_subsystem =
                    Some(args.get(i).ok_or("missing --sftp-server")?.clone());
            }
            "--keychain" => {
                keychain_enabled = true;
                force_keychain = true;
                sftp_opts.use_keychain = true;
            }
            "--no-keychain" => {
                keychain_enabled = false;
                force_keychain = false;
                sftp_opts.use_keychain = false;
            }
            "--save-keychain" => save_keychain = true,
            "--no-pipeline" => cfg.pipeline = false,
            "--direct-io" => cfg.direct_io = true,
            "-q" | "--quiet" => {
                cfg.quiet = true;
                mcfg.quiet = true;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown mirror option: {flag}"));
            }
            v => pos.push(v.to_string()),
        }
        i += 1;
    }

    if pos.is_empty() {
        return Err("usage: rustftp mirror <ftp|sftp-url> [local-dir] [OPTIONS]".to_string());
    }
    let mut url = FtpUrl::parse(&pos[0])?;
    keychain::resolve_url_credentials(&mut url, keychain_enabled, force_keychain);

    // If -f / --fuzzy is passed, fuzzy-match the remote directory leaf before mirroring!
    if fuzzy_dir {
        let (query, cands) = mirror::resolve_fuzzy_candidates(&url, None, true, &cfg, &sftp_opts)?;
        let best = cands
            .into_iter()
            .next()
            .ok_or_else(|| format!("no remote directory fuzzy-matched '{query}'"))?;
        if !mcfg.quiet {
            eprintln!(
                "Fuzzy matched dir '{query}' -> {} (score {})",
                best.url, best.score
            );
        }
        url = best.url;
    }

    let local_dir = output
        .or_else(|| pos.get(1).map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(url.filename()));

    let stats = mirror::mirror_directory(&url, &local_dir, &cfg, &sftp_opts, &mcfg)?;
    if save_keychain && url.has_explicit_pass {
        let _ = keychain::store_password(&url, &url.user, &url.pass);
    }
    if !mcfg.dry_run {
        println!(
            "Mirrored {} downloaded, {} skipped, {} failed (of {} matched) -> {} in {:.3}s",
            stats.files_downloaded,
            stats.files_skipped,
            stats.files_failed,
            stats.files_matched,
            local_dir.display(),
            stats.elapsed.as_secs_f64()
        );
        println!(
            "Total: {:.2} MB ({:.2} MB/s)",
            stats.bytes_downloaded as f64 / 1e6,
            stats.throughput_mbps
        );
    }
    if stats.files_failed > 0 {
        return Err(format!("{} files failed during mirror", stats.files_failed));
    }
    Ok(())
}

fn cmd_put(args: &[String]) -> Result<(), String> {
    let mut cfg = TransferConfig::default();
    cfg.connections = 4; // SFTP parallel upload default (FTP upload uses single STOR)
    let mut sftp_opts = SftpOptions::default();
    let mut pos: Vec<String> = Vec::new();
    let mut keychain_enabled = true;
    let mut force_keychain = false;
    let mut save_keychain = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-n" | "--connections" => {
                i += 1;
                cfg.connections = args
                    .get(i)
                    .ok_or("missing -n value")?
                    .parse()
                    .map_err(|_| "invalid -n value")?;
            }
            "--buf-kb" => {
                i += 1;
                cfg.buf_bytes = args
                    .get(i)
                    .ok_or("missing --buf-kb")?
                    .parse::<usize>()
                    .map_err(|_| "invalid --buf-kb")?
                    * 1024;
            }
            "--sock-buf-kb" => {
                i += 1;
                cfg.sock_buf_bytes = args
                    .get(i)
                    .ok_or("missing --sock-buf-kb")?
                    .parse::<usize>()
                    .map_err(|_| "invalid --sock-buf-kb")?
                    * 1024;
            }
            "-i" | "--identity" => {
                i += 1;
                sftp_opts.identity = Some(args.get(i).ok_or("missing -i value")?.clone());
            }
            "--ssh-opt" => {
                i += 1;
                sftp_opts
                    .ssh_opts
                    .push(args.get(i).ok_or("missing --ssh-opt value")?.clone());
            }
            "--sftp-chunk-kb" => {
                i += 1;
                let kb: u32 = args
                    .get(i)
                    .ok_or("missing --sftp-chunk-kb")?
                    .parse()
                    .map_err(|_| "invalid --sftp-chunk-kb")?;
                sftp_opts.chunk_bytes = Some(kb * 1024);
            }
            "--sftp-inflight" => {
                i += 1;
                sftp_opts.max_inflight = args
                    .get(i)
                    .ok_or("missing --sftp-inflight")?
                    .parse()
                    .map_err(|_| "invalid --sftp-inflight")?;
            }
            "--sftp-server" => {
                i += 1;
                sftp_opts.direct_subsystem =
                    Some(args.get(i).ok_or("missing --sftp-server")?.clone());
            }
            "--keychain" => {
                keychain_enabled = true;
                force_keychain = true;
                sftp_opts.use_keychain = true;
            }
            "--no-keychain" => {
                keychain_enabled = false;
                force_keychain = false;
                sftp_opts.use_keychain = false;
            }
            "--save-keychain" => save_keychain = true,
            "-q" | "--quiet" => cfg.quiet = true,
            x => pos.push(x.to_string()),
        }
        i += 1;
    }
    if pos.len() < 2 {
        return Err("usage: rustftp put <local-file> <ftp|sftp-url>".to_string());
    }
    let local = PathBuf::from(&pos[0]);
    let mut url = FtpUrl::parse(&pos[1])?;
    keychain::resolve_url_credentials(&mut url, keychain_enabled, force_keychain);
    let stats = if url.is_sftp() {
        sftp::upload(&local, &url, &cfg, &sftp_opts)?
    } else {
        engine::upload(&local, &url, &cfg)?
    };
    if save_keychain && url.has_explicit_pass {
        let _ = keychain::store_password(&url, &url.user, &url.pass);
    }
    print_stats_human("Uploaded", &stats, &local);
    Ok(())
}

fn parse_sftp_meta_args(args: &[String]) -> Result<(FtpUrl, SftpOptions), String> {
    let mut sftp_opts = SftpOptions::default();
    let mut raw: Option<String> = None;
    let mut keychain_enabled = true;
    let mut force_keychain = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-i" | "--identity" => {
                i += 1;
                sftp_opts.identity = Some(args.get(i).ok_or("missing -i value")?.clone());
            }
            "--ssh-opt" => {
                i += 1;
                sftp_opts
                    .ssh_opts
                    .push(args.get(i).ok_or("missing --ssh-opt value")?.clone());
            }
            "--sftp-server" => {
                i += 1;
                sftp_opts.direct_subsystem =
                    Some(args.get(i).ok_or("missing --sftp-server")?.clone());
            }
            "--keychain" => {
                keychain_enabled = true;
                force_keychain = true;
                sftp_opts.use_keychain = true;
            }
            "--no-keychain" => {
                keychain_enabled = false;
                force_keychain = false;
                sftp_opts.use_keychain = false;
            }
            other if !other.starts_with('-') => raw = Some(other.to_string()),
            flag => return Err(format!("unknown option: {flag}")),
        }
        i += 1;
    }
    let url_str = raw.ok_or("missing <ftp|sftp-url>")?;
    let mut url = FtpUrl::parse(&url_str)?;
    keychain::resolve_url_credentials(&mut url, keychain_enabled, force_keychain);
    Ok((url, sftp_opts))
}

fn cmd_auth(args: &[String]) -> Result<(), String> {
    if args.len() < 2 {
        return Err(
            "usage: rustftp auth <set|get|delete> <ftp|sftp://[user@]host[:port]> [--password-stdin] [--reveal]"
                .to_string(),
        );
    }
    let action = args[0].as_str();
    let mut url_str: Option<String> = None;
    let mut from_stdin = false;
    let mut reveal = false;
    for a in &args[1..] {
        match a.as_str() {
            "--password-stdin" => from_stdin = true,
            "--reveal" => reveal = true,
            flag if flag.starts_with('-') => return Err(format!("unknown auth option: {flag}")),
            v => url_str = Some(v.to_string()),
        }
    }
    let raw_url = url_str.ok_or("missing <ftp|sftp-url>")?;
    let url = FtpUrl::parse(&raw_url)?;

    match action {
        "set" | "add" | "save" => {
            if !url.has_explicit_user || url.user.is_empty() {
                return Err(
                    "specify username in URL, e.g. rustftp auth set sftp://user@host".to_string(),
                );
            }
            let password = if url.has_explicit_pass {
                url.pass.clone()
            } else {
                keychain::read_password_prompt(
                    &format!("Password for {}@{}:{}: ", url.user, url.host, url.port),
                    from_stdin,
                )?
            };
            keychain::store_password(&url, &url.user, &password)?;
            println!(
                "Saved macOS Keychain credential for {}@{}:{} ({})",
                url.user,
                url.host,
                url.port,
                if url.is_sftp() { "sftp" } else { "ftp" }
            );
            Ok(())
        }
        "get" | "show" | "check" => match keychain::find_credential(&url)? {
            Some(cred) => {
                println!(
                    "Found macOS Keychain credential: {}@{}:{} ({})",
                    cred.account,
                    url.host,
                    url.port,
                    if url.is_sftp() { "sftp" } else { "ftp" }
                );
                if reveal {
                    println!("Password: {}", cred.password);
                }
                Ok(())
            }
            None => Err(format!(
                "no macOS Keychain credential found for {}:{}",
                url.host, url.port
            )),
        },
        "delete" | "rm" | "remove" => {
            keychain::delete_password(&url)?;
            println!(
                "Deleted macOS Keychain credential for {}:{} ({})",
                url.host,
                url.port,
                if url.is_sftp() { "sftp" } else { "ftp" }
            );
            Ok(())
        }
        other => Err(format!("unknown auth action '{other}' (expected set, get, or delete)")),
    }
}

fn cmd_ls(args: &[String]) -> Result<(), String> {
    let (url, sftp_opts) = parse_sftp_meta_args(args)?;
    let listing = if url.is_sftp() {
        sftp::list_remote(&url, &TransferConfig::default(), &sftp_opts)?
    } else {
        engine::list_remote(&url, &TransferConfig::default())?
    };
    print!("{listing}");
    Ok(())
}

fn cmd_stat(args: &[String]) -> Result<(), String> {
    let (url, sftp_opts) = parse_sftp_meta_args(args)?;
    if url.is_sftp() {
        let st = sftp::stat_remote(&url, &TransferConfig::default(), &sftp_opts)?;
        println!("URL:            {url}");
        println!("Protocol:       SFTP v{}", st.server_version);
        println!(
            "Size:           {}",
            st.size
                .map(|s| format!("{s} bytes ({:.2} MB)", s as f64 / 1e6))
                .unwrap_or_else(|| "unknown".to_string())
        );
        if let Some(p) = st.permissions {
            println!("Permissions:    {:o}", p & 0o7777);
        }
        println!("OpenSSH limits: {}", st.has_openssh_limits);
        println!(
            "Chunk sizes:    read={} KiB, write={} KiB",
            st.max_read_len / 1024,
            st.max_write_len / 1024
        );
    } else {
        let (addr, caps) = engine::stat_remote(&url, &TransferConfig::default())?;
        println!("URL:       {url}");
        println!("Resolved:  {addr}");
        println!(
            "Size:      {}",
            caps.file_size
                .map(|s| format!("{s} bytes ({:.2} MB)", s as f64 / 1e6))
                .unwrap_or_else(|| "unknown".to_string())
        );
        println!("REST:      {}", caps.supports_rest);
        println!("EPSV:      {}", caps.supports_epsv);
        println!("Pipeline:  {}", caps.supports_pipeline);
    }
    Ok(())
}

fn cmd_serve(args: &[String]) -> Result<(), String> {
    let mut root = PathBuf::from(".");
    let mut port: u16 = 2121;
    let mut mem_files: HashMap<String, u64> = HashMap::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" | "-p" => {
                i += 1;
                port = args
                    .get(i)
                    .ok_or("missing --port")?
                    .parse()
                    .map_err(|_| "invalid port")?;
            }
            "--mem-file" => {
                i += 1;
                let spec = args.get(i).ok_or("missing --mem-file")?;
                let (name, mb_str) = spec
                    .split_once(':')
                    .ok_or("expected --mem-file <name>:<size_mb>")?;
                let mb: u64 = mb_str.parse().map_err(|_| "invalid size_mb")?;
                mem_files.insert(name.to_string(), mb * 1024 * 1024);
            }
            p if !p.starts_with('-') => root = PathBuf::from(p),
            other => return Err(format!("unknown serve option: {other}")),
        }
        i += 1;
    }

    let srv = BenchFtpServer::new(root, mem_files);
    srv.run(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
        .map_err(|e| format!("server error: {e}"))
}

/// Fixed, low-variance pi-autoresearch 2.0 benchmark suite:
/// Warmup + median of N trials across 4 complementary workloads + bit-exact SHA-256 checks.
/// Prints stage timings and `METRIC <name>=<value>` lines.
fn cmd_bench_suite(args: &[String]) -> Result<(), String> {
    let mut trials: usize = 3;
    let mut check_only = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--trials" => {
                i += 1;
                trials = args
                    .get(i)
                    .ok_or("missing --trials")?
                    .parse()
                    .map_err(|_| "invalid --trials")?;
            }
            "--check-only" => check_only = true,
            other => return Err(format!("unknown bench-suite arg: {other}")),
        }
        i += 1;
    }

    let tmp_dir = PathBuf::from("/tmp/rustftp_auto_bench");
    let _ = std::fs::create_dir_all(&tmp_dir);

    // 1. Start fast local server (1 GiB + 2 GiB + 64 MiB virtual files)
    let mut mem_fast = HashMap::new();
    mem_fast.insert("f1g.bin".to_string(), 1024 * 1024 * 1024);
    mem_fast.insert("f2g.bin".to_string(), 2048 * 1024 * 1024);
    mem_fast.insert("f64m.bin".to_string(), 64 * 1024 * 1024);
    let srv_fast = BenchFtpServer::new(tmp_dir.clone(), mem_fast);
    let addr_fast = srv_fast
        .spawn_background(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .map_err(|e| format!("fast server bind: {e}"))?;

    // Expected SHA-256 for our deterministic 4 MiB PRNG pattern at 1 GiB and 64 MiB
    const EXPECTED_SHA_1G: &str =
        "bc6bafce75608c8e8a82766d0a6f5569da87f1f8a68befd8bae079e3045e3c45";

    let url_1g = FtpUrl::parse(&format!("ftp://{addr_fast}/f1g.bin"))?;
    let url_2g = FtpUrl::parse(&format!("ftp://{addr_fast}/f2g.bin"))?;
    let url_64m = FtpUrl::parse(&format!("ftp://{addr_fast}/f64m.bin"))?;

    if check_only {
        // Strict correctness check: verify 1 GiB at n=1 & n=16, plus WAN-sim 64 MiB at n=16
        let mut cfg = TransferConfig::default();
        cfg.quiet = true;
        cfg.verify_sha256 = true;

        cfg.connections = 1;
        let out1 = tmp_dir.join("chk_1g_1c.bin");
        let s1 = engine::download(&[url_1g.clone()], &out1, &cfg)?;
        let _ = std::fs::remove_file(&out1);
        if s1.sha256.as_deref() != Some(EXPECTED_SHA_1G) {
            return Err(format!("1G 1c SHA mismatch: {:?}", s1.sha256));
        }

        cfg.connections = 16;
        let out16 = tmp_dir.join("chk_1g_16c.bin");
        let s16 = engine::download(&[url_1g.clone()], &out16, &cfg)?;
        let _ = std::fs::remove_file(&out16);
        if s16.sha256.as_deref() != Some(EXPECTED_SHA_1G) {
            return Err(format!("1G 16c SHA mismatch: {:?}", s16.sha256));
        }

        // Reference 64 MiB SHA from 1c fast server, then verify WAN-sim 16c matches bit-for-bit
        cfg.connections = 1;
        let out_ref = tmp_dir.join("chk_64m_ref.bin");
        let s_ref = engine::download(&[url_64m], &out_ref, &cfg)?;
        let _ = std::fs::remove_file(&out_ref);

        let mut mem_wan = HashMap::new();
        mem_wan.insert("f64m.bin".to_string(), 64 * 1024 * 1024);
        let srv_wan = BenchFtpServer::with_wan_sim(
            tmp_dir.clone(),
            mem_wan,
            WanSimConfig {
                rtt_ms: 40,
                per_conn_bps: 4 * 1024 * 1024,
                straggler_bps: 400 * 1024,
                max_conns: 10,
            },
        );
        let addr_wan = srv_wan
            .spawn_background(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .map_err(|e| format!("wan server bind: {e}"))?;
        let url_wan = FtpUrl::parse(&format!("ftp://{addr_wan}/f64m.bin"))?;

        cfg.connections = 16;
        let out_wan = tmp_dir.join("chk_64m_wan.bin");
        let s_wan = engine::download(&[url_wan], &out_wan, &cfg)?;
        let _ = std::fs::remove_file(&out_wan);
        if s_wan.sha256 != s_ref.sha256 {
            return Err(format!(
                "64M WAN-sim SHA mismatch: {:?} != {:?}",
                s_wan.sha256, s_ref.sha256
            ));
        }
        println!("CHECKS OK (1G 1c, 1G 16c, 64M WAN-sim 16c bit-for-bit verified)");
        return Ok(());
    }

    let median = |vals: &mut Vec<f64>| -> f64 {
        vals.sort_by(|a, b| a.partial_cmp(b).unwrap());
        vals[vals.len() / 2]
    };

    let mut cfg = TransferConfig::default();
    cfg.quiet = true;

    // Stage 1: disk_1c (1 GiB -> APFS disk, 1 connection)
    let t_s1 = Instant::now();
    cfg.connections = 1;
    let out_disk = tmp_dir.join("bench_disk.bin");
    let _ = engine::download(&[url_1g.clone()], &out_disk, &cfg)?; // warmup
    let _ = std::fs::remove_file(&out_disk);
    let mut vals_d1 = Vec::with_capacity(trials);
    for _ in 0..trials {
        let s = engine::download(&[url_1g.clone()], &out_disk, &cfg)?;
        vals_d1.push(s.throughput_mbps);
        let _ = std::fs::remove_file(&out_disk);
    }
    let disk_1c_mbps = median(&mut vals_d1);
    let stage1_ms = t_s1.elapsed().as_millis();

    // Stage 2: disk_16c (1 GiB -> APFS disk, 16 connections)
    let t_s2 = Instant::now();
    cfg.connections = 16;
    let _ = engine::download(&[url_1g.clone()], &out_disk, &cfg)?; // warmup
    let _ = std::fs::remove_file(&out_disk);
    let mut vals_d16 = Vec::with_capacity(trials);
    for _ in 0..trials {
        let s = engine::download(&[url_1g.clone()], &out_disk, &cfg)?;
        vals_d16.push(s.throughput_mbps);
        let _ = std::fs::remove_file(&out_disk);
    }
    let disk_16c_mbps = median(&mut vals_d16);
    let stage2_ms = t_s2.elapsed().as_millis();

    // Stage 3: null_16c (2 GiB -> /dev/null, 16 connections — pure multi-core TCP engine)
    let t_s3 = Instant::now();
    cfg.connections = 16;
    let null_path = PathBuf::from("/dev/null");
    let _ = engine::download(&[url_2g.clone()], &null_path, &cfg)?; // warmup
    let mut vals_n16 = Vec::with_capacity(trials);
    for _ in 0..trials {
        let s = engine::download(&[url_2g.clone()], &null_path, &cfg)?;
        vals_n16.push(s.throughput_mbps);
    }
    let null_16c_mbps = median(&mut vals_n16);
    let stage3_ms = t_s3.elapsed().as_millis();

    // Stage 4: wan_straggler (64 MiB, 40ms RTT, 4 MB/s normal, 0.4 MB/s straggler, 10-conn cap, -n 16)
    let t_s4 = Instant::now();
    let mut vals_wan = Vec::with_capacity(trials);
    for _ in 0..trials {
        let mut mem_wan = HashMap::new();
        mem_wan.insert("f64m.bin".to_string(), 64 * 1024 * 1024);
        let srv_wan = BenchFtpServer::with_wan_sim(
            tmp_dir.clone(),
            mem_wan,
            WanSimConfig {
                rtt_ms: 40,
                per_conn_bps: 4 * 1024 * 1024,
                straggler_bps: 400 * 1024,
                max_conns: 10,
            },
        );
        let addr_wan = srv_wan
            .spawn_background(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .map_err(|e| format!("wan server bind: {e}"))?;
        let url_wan = FtpUrl::parse(&format!("ftp://{addr_wan}/f64m.bin"))?;
        cfg.connections = 16;
        let s = engine::download(&[url_wan], &out_disk, &cfg)?;
        vals_wan.push(s.throughput_mbps);
        let _ = std::fs::remove_file(&out_disk);
    }
    let wan_straggler_mbps = median(&mut vals_wan);
    let stage4_ms = t_s4.elapsed().as_millis();

    let composite_score =
        (disk_1c_mbps * disk_16c_mbps * null_16c_mbps * (wan_straggler_mbps * 100.0)).powf(0.25);

    println!("STAGE disk_1c_ms={stage1_ms}");
    println!("STAGE disk_16c_ms={stage2_ms}");
    println!("STAGE null_16c_ms={stage3_ms}");
    println!("STAGE wan_straggler_ms={stage4_ms}");
    println!("METRIC disk_1c_mbps={disk_1c_mbps:.2}");
    println!("METRIC disk_16c_mbps={disk_16c_mbps:.2}");
    println!("METRIC null_16c_mbps={null_16c_mbps:.2}");
    println!("METRIC wan_straggler_mbps={wan_straggler_mbps:.2}");
    println!("METRIC composite_score={composite_score:.2}");
    Ok(())
}

fn find_lftp() -> String {
    for cand in ["/opt/homebrew/bin/lftp", "/usr/local/bin/lftp", "/usr/bin/lftp", "lftp"] {
        if std::path::Path::new(cand).exists() || cand == "lftp" {
            return cand.to_string();
        }
    }
    "lftp".to_string()
}

fn cmd_bench_local(args: &[String]) -> Result<(), String> {
    let mut size_mb: u64 = 1024;
    let mut pass_args: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--size-mb" {
            i += 1;
            size_mb = args
                .get(i)
                .ok_or("missing --size-mb")?
                .parse()
                .map_err(|_| "invalid --size-mb")?;
        } else {
            pass_args.push(args[i].clone());
        }
        i += 1;
    }

    let mut mem_files = HashMap::new();
    let fname = format!("test_{size_mb}m.bin");
    mem_files.insert(fname.clone(), size_mb * 1024 * 1024);
    let srv = BenchFtpServer::new(PathBuf::from("/tmp"), mem_files);
    let addr = srv
        .spawn_background(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .map_err(|e| format!("failed to start local bench server: {e}"))?;

    let mut full_args = vec![format!("ftp://{addr}/{fname}")];
    full_args.extend(pass_args);
    cmd_bench(&full_args)
}

fn cmd_bench(args: &[String]) -> Result<(), String> {
    let mut url_str: Option<String> = None;
    let mut conns_list: Vec<usize> = vec![1, 8, 16, 32];
    let mut runs: usize = 1;
    let mut null_sink = false;
    let mut verify = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--connections" | "-c" => {
                i += 1;
                let s = args.get(i).ok_or("missing --connections")?;
                conns_list = s
                    .split(',')
                    .map(|p| p.trim().parse::<usize>())
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| "invalid --connections list")?;
            }
            "--runs" => {
                i += 1;
                runs = args
                    .get(i)
                    .ok_or("missing --runs")?
                    .parse()
                    .map_err(|_| "invalid --runs")?;
            }
            "--null-sink" => null_sink = true,
            "--verify" => verify = true,
            u if !u.starts_with('-') => url_str = Some(u.to_string()),
            other => return Err(format!("unknown bench option: {other}")),
        }
        i += 1;
    }

    let raw_url = url_str.ok_or("usage: rustftp bench <ftp-url> [options]")?;
    let url = FtpUrl::parse(&raw_url)?;
    let tmp_dir = PathBuf::from("/tmp/rustftp_bench");
    let _ = std::fs::create_dir_all(&tmp_dir);

    println!("Benchmark Target: {raw_url}");
    println!(
        "| Tool | Connections | Time (s) | Speed (MB/s) | Speed (MiB/s) | Notes |"
    );
    println!("|---|---:|---:|---:|---:|---|");

    let mut ref_sha: Option<String> = None;

    for &n in &conns_list {
        for r in 0..runs {
            // 1. rustftp
            let out_rust = if null_sink {
                PathBuf::from("/dev/null")
            } else {
                tmp_dir.join(format!("rust_{n}_{r}.bin"))
            };
            let mut cfg = TransferConfig::default();
            cfg.connections = n;
            cfg.quiet = true;
            cfg.verify_sha256 = verify && !null_sink;
            let stats = if url.is_sftp() {
                sftp::download(&[url.clone()], &out_rust, &cfg, &SftpOptions::default())?
            } else {
                engine::download(&[url.clone()], &out_rust, &cfg)?
            };
            if let Some(ref h) = stats.sha256 {
                if let Some(ref expected) = ref_sha {
                    if expected != h {
                        return Err(format!("SHA-256 mismatch for rustftp -n {n}!"));
                    }
                } else {
                    ref_sha = Some(h.clone());
                }
            }
            let note = format!(
                "peak={}, steals={}, ext={}, cap={}",
                stats.peak_workers, stats.steals, stats.extensions, stats.server_cap_hit
            );
            println!(
                "| **rustftp** | {n} | {:.3} | **{:.2}** | {:.2} | {note} |",
                stats.elapsed.as_secs_f64(),
                stats.throughput_mbps,
                stats.throughput_mibps
            );
            if !null_sink {
                let _ = std::fs::remove_file(&out_rust);
            }

            // 2. lftp
            let out_lftp = if null_sink {
                PathBuf::from("/dev/null")
            } else {
                tmp_dir.join(format!("lftp_{n}_{r}.bin"))
            };
            if !null_sink {
                let _ = std::fs::remove_file(&out_lftp);
            }
            let lftp_bin = find_lftp();
            let lftp_cmd = if n == 1 {
                format!(
                    "set net:timeout 15; set net:max-retries 2; set xfer:clobber on; get {} -o {}; quit",
                    raw_url,
                    out_lftp.display()
                )
            } else {
                format!(
                    "set net:timeout 15; set net:max-retries 2; set xfer:clobber on; set pget:default-n {n}; pget -n {n} {} -o {}; quit",
                    raw_url,
                    out_lftp.display()
                )
            };
            let t0 = Instant::now();
            let status = Command::new(&lftp_bin)
                .args(["-e", &lftp_cmd])
                .status()
                .map_err(|e| format!("failed to run {lftp_bin}: {e}"))?;
            let dt = t0.elapsed();
            if !status.success() {
                println!("| lftp | {n} | FAILED | - | - | exit {:?} |", status.code());
            } else {
                if verify && !null_sink {
                    let h = sys::sha256_file(&out_lftp)
                        .map_err(|e| format!("lftp sha256 error: {e}"))?;
                    if let Some(ref expected) = ref_sha {
                        if expected != &h {
                            return Err(format!("SHA-256 mismatch vs lftp at n={n}!"));
                        }
                    } else {
                        ref_sha = Some(h);
                    }
                }
                let secs = dt.as_secs_f64().max(1e-9);
                let mbps = (stats.bytes as f64 / 1e6) / secs;
                let mibps = (stats.bytes as f64 / (1024.0 * 1024.0)) / secs;
                let speedup = stats.throughput_mbps / mbps.max(1e-9);
                println!(
                    "| lftp | {n} | {:.3} | {:.2} | {:.2} | rustftp is {:.2}x |",
                    secs, mbps, mibps, speedup
                );
            }
            if !null_sink {
                let _ = std::fs::remove_file(&out_lftp);
            }
        }
    }

    if let Some(h) = ref_sha {
        println!("\nVerified SHA-256 (bit-for-bit identical): `{h}`");
    }
    Ok(())
}

fn print_stats_human(verb: &str, s: &TransferStats, out: &PathBuf) {
    println!(
        "{verb} {:.2} MB ({} bytes) -> {} in {:.3}s",
        s.bytes as f64 / 1e6,
        s.bytes,
        out.display(),
        s.elapsed.as_secs_f64()
    );
    println!(
        "Throughput: {:.2} MB/s ({:.2} MiB/s | {:.2} Gbps)",
        s.throughput_mbps,
        s.throughput_mibps,
        (s.throughput_mbps * 8.0) / 1000.0
    );
    println!(
        "Parallelism: peak {}/{} conns (server_cap={}) | steals={}, contiguous_ext={}, hedges={}",
        s.peak_workers,
        s.requested_workers,
        s.server_cap_hit,
        s.steals,
        s.extensions,
        s.hedges
    );
    if let Some(ref h) = s.sha256 {
        println!("SHA-256:    {h}");
    }
}

fn print_stats_json(s: &TransferStats) {
    println!(
        "{{\"bytes\":{},\"elapsed_s\":{:.6},\"mb_per_s\":{:.3},\"mib_per_s\":{:.3},\"gbps\":{:.4},\"peak_workers\":{},\"requested_workers\":{},\"server_cap_hit\":{},\"steals\":{},\"extensions\":{},\"hedges\":{},\"sha256\":{}}}",
        s.bytes,
        s.elapsed.as_secs_f64(),
        s.throughput_mbps,
        s.throughput_mibps,
        (s.throughput_mbps * 8.0) / 1000.0,
        s.peak_workers,
        s.requested_workers,
        s.server_cap_hit,
        s.steals,
        s.extensions,
        s.hedges,
        s.sha256
            .as_ref()
            .map(|h| format!("\"{h}\""))
            .unwrap_or_else(|| "null".to_string())
    );
}
