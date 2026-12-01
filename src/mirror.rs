use crate::engine::{self, FtpMirrorSession, RemoteEntry, TransferConfig};
use crate::fuzzy;
use crate::sftp::{self, SftpMirrorSession, SftpOptions};
use crate::url::FtpUrl;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

const LARGE_FILE_THRESHOLD: u64 = 16 * 1024 * 1024; // 16 MiB switches from warm-session single-stream to full multi-conn parallel engine

#[derive(Debug, Clone)]
pub struct MirrorConfig {
    pub parallel_files: usize,
    pub max_depth: Option<usize>,
    pub overwrite: bool,
    pub dry_run: bool,
    pub fuzzy_filter: Option<String>,
    pub quiet: bool,
}

impl Default for MirrorConfig {
    fn default() -> Self {
        Self {
            parallel_files: 6,
            max_depth: None,
            overwrite: false,
            dry_run: false,
            fuzzy_filter: None,
            quiet: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MirrorStats {
    pub files_matched: usize,
    pub files_downloaded: usize,
    pub files_skipped: usize,
    pub files_failed: usize,
    pub bytes_downloaded: u64,
    pub elapsed: std::time::Duration,
    pub throughput_mbps: f64,
}

#[derive(Debug, Clone)]
pub struct FuzzyCandidate {
    pub url: FtpUrl,
    pub entry: RemoteEntry,
    pub score: i32,
}

#[derive(Debug, Clone)]
struct PlannedFile {
    remote_path: String,
    rel_path: String,
    size: u64,
    fuzzy_score: Option<i32>,
}

/// Split a remote URL path into `(parent_dir, query_leaf)` for fuzzy resolution.
pub fn split_parent_and_query(path: &str) -> (String, String) {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return ("/".to_string(), String::new());
    }
    match trimmed.rfind('/') {
        Some(0) => ("/".to_string(), trimmed[1..].to_string()),
        Some(idx) => (trimmed[..idx].to_string(), trimmed[idx + 1..].to_string()),
        None => ("/".to_string(), trimmed.to_string()),
    }
}

fn join_remote_path(dir: &str, name: &str) -> String {
    if dir == "/" || dir.is_empty() {
        format!("/{name}")
    } else {
        format!("{}/{name}", dir.trim_end_matches('/'))
    }
}

/// List a remote directory for either FTP or SFTP.
pub fn list_remote_entries(
    url: &FtpUrl,
    cfg: &TransferConfig,
    sftp_opts: &SftpOptions,
) -> Result<Vec<RemoteEntry>, String> {
    if url.is_sftp() {
        sftp::list_entries(url, cfg, sftp_opts)
    } else {
        engine::list_entries(url, cfg)
    }
}

/// Resolve a fuzzy query against a remote directory (FTP or SFTP).
/// If `explicit_query` is `Some(q)`, lists `url.path` directly and matches `q`.
/// Otherwise splits `url.path` into `(parent_dir, leaf_query)`, lists `parent_dir`, and matches `leaf_query`.
pub fn resolve_fuzzy_candidates(
    url: &FtpUrl,
    explicit_query: Option<&str>,
    want_dirs: bool,
    cfg: &TransferConfig,
    sftp_opts: &SftpOptions,
) -> Result<(String, Vec<FuzzyCandidate>), String> {
    let (parent_dir, query) = match explicit_query {
        Some(q) => (url.path.clone(), q.to_string()),
        None => split_parent_and_query(&url.path),
    };
    if query.is_empty() {
        return Err(format!(
            "fuzzy matching requires a query segment in {} or an explicit query",
            url.path
        ));
    }

    let mut parent_url = url.clone();
    parent_url.path = parent_dir.clone();
    let entries = list_remote_entries(&parent_url, cfg, sftp_opts)?;

    // Filter to desired type first (files for `get`, dirs for `mirror`), falling back to all entries
    let typed: Vec<RemoteEntry> = entries
        .iter()
        .filter(|e| if want_dirs { e.is_dir } else { !e.is_dir })
        .cloned()
        .collect();
    let pool = if !typed.is_empty() { typed } else { entries };

    let ranked = fuzzy::rank_matches(&query, &pool, |e| &e.name);
    let out: Vec<FuzzyCandidate> = ranked
        .into_iter()
        .map(|m| {
            let mut target_url = url.clone();
            target_url.path = join_remote_path(&parent_dir, &m.item.name);
            FuzzyCandidate {
                url: target_url,
                entry: m.item.clone(),
                score: m.score,
            }
        })
        .collect();

    Ok((query, out))
}

/// Suggest top 3 fuzzy matches from the parent directory when an exact `get` returns NotFound.
pub fn suggest_similar(
    url: &FtpUrl,
    cfg: &TransferConfig,
    sftp_opts: &SftpOptions,
) -> Vec<FuzzyCandidate> {
    match resolve_fuzzy_candidates(url, None, false, cfg, sftp_opts) {
        Ok((_, mut cands)) => {
            cands.truncate(3);
            cands
        }
        Err(_) => Vec::new(),
    }
}

enum WarmSession {
    Ftp(FtpMirrorSession),
    Sftp(SftpMirrorSession),
}

impl WarmSession {
    fn connect(
        url: &FtpUrl,
        ftp_addr: Option<SocketAddr>,
        cfg: &TransferConfig,
        sftp_opts: &SftpOptions,
    ) -> Result<Self, String> {
        if url.is_sftp() {
            Ok(WarmSession::Sftp(SftpMirrorSession::connect(
                url, cfg, sftp_opts,
            )?))
        } else {
            let addr = match ftp_addr {
                Some(a) => a,
                None => url.resolve()?[0],
            };
            Ok(WarmSession::Ftp(FtpMirrorSession::connect(url, addr, cfg)?))
        }
    }

    fn list_dir(&mut self, remote_dir: &str) -> Result<Vec<RemoteEntry>, String> {
        match self {
            WarmSession::Ftp(s) => s.list_dir(remote_dir),
            WarmSession::Sftp(s) => s.list_dir(remote_dir),
        }
    }

    fn download_small_file(&mut self, remote_path: &str, local_path: &Path) -> Result<u64, String> {
        match self {
            WarmSession::Ftp(s) => s.download_small_file(remote_path, local_path),
            WarmSession::Sftp(s) => s.download_small_file(remote_path, local_path),
        }
    }

    fn close(self) {
        match self {
            WarmSession::Ftp(s) => s.close(),
            WarmSession::Sftp(s) => s.close(),
        }
    }
}

/// High-performance parallel recursive directory mirror (works identically for FTP and SFTP!).
pub fn mirror_directory(
    root_url: &FtpUrl,
    local_root: &Path,
    cfg: &TransferConfig,
    sftp_opts: &SftpOptions,
    mcfg: &MirrorConfig,
) -> Result<MirrorStats, String> {
    let t_start = Instant::now();
    let ftp_addr = if root_url.is_sftp() {
        None
    } else {
        Some(root_url.resolve()?[0])
    };

    // 1. Recursive directory crawl using a persistent warm session
    let mut crawler = WarmSession::connect(root_url, ftp_addr, cfg, sftp_opts)?;
    let mut dir_queue: VecDeque<(String, String, usize)> = VecDeque::new();
    let clean_root = if root_url.path.is_empty() {
        "/".to_string()
    } else {
        root_url.path.trim_end_matches('/').to_string()
    };
    let clean_root_display = if clean_root.is_empty() {
        "/".to_string()
    } else {
        clean_root
    };
    dir_queue.push_back((clean_root_display.clone(), String::new(), 0));

    let mut discovered: Vec<PlannedFile> = Vec::new();
    let mut dirs_visited = 0usize;

    while let Some((remote_dir, rel_prefix, depth)) = dir_queue.pop_front() {
        dirs_visited += 1;
        let entries = match crawler.list_dir(&remote_dir) {
            Ok(e) => e,
            Err(e) => {
                if dirs_visited == 1 {
                    crawler.close();
                    return Err(format!("failed to list remote root {remote_dir}: {e}"));
                }
                if !mcfg.quiet {
                    eprintln!("warning: skipping unreadable dir {remote_dir}: {e}");
                }
                continue;
            }
        };

        for ent in entries {
            // Avoid infinite symlink loops
            if ent.is_symlink && ent.is_dir {
                continue;
            }
            let child_remote = join_remote_path(&remote_dir, &ent.name);
            let child_rel = if rel_prefix.is_empty() {
                ent.name.clone()
            } else {
                format!("{rel_prefix}/{}", ent.name)
            };

            if ent.is_dir {
                let within_depth = mcfg.max_depth.map_or(true, |max_d| depth < max_d);
                if within_depth {
                    dir_queue.push_back((child_remote, child_rel, depth + 1));
                }
            } else {
                discovered.push(PlannedFile {
                    remote_path: child_remote,
                    rel_path: child_rel,
                    size: ent.size,
                    fuzzy_score: None,
                });
            }
        }
    }
    crawler.close();

    // 2. Apply optional fuzzy filter (`--match <query>`) across relative paths!
    let planned: Vec<PlannedFile> = if let Some(ref query) = mcfg.fuzzy_filter {
        let mut ranked = fuzzy::rank_matches(query, &discovered, |f| &f.rel_path);
        // Prefer literal alphanumeric identifiers, such as S01E12, when present.
        // Fall back to fuzzy matching when no candidate contains the identifier.
        for token in query.split_whitespace().filter(|token| {
            token.chars().any(|c| c.is_ascii_digit())
                && token.chars().any(|c| c.is_ascii_alphabetic())
        }) {
            let token = token.to_ascii_lowercase();
            if ranked
                .iter()
                .any(|m| m.text.to_ascii_lowercase().contains(&token))
            {
                ranked.retain(|m| m.text.to_ascii_lowercase().contains(&token));
            }
        }
        ranked
            .into_iter()
            .map(|m| {
                let mut pf = m.item.clone();
                pf.fuzzy_score = Some(m.score);
                pf
            })
            .collect()
    } else {
        discovered
    };

    let files_matched = planned.len();
    if !mcfg.quiet {
        let total_mb: f64 = planned.iter().map(|f| f.size as f64).sum::<f64>() / 1e6;
        match &mcfg.fuzzy_filter {
            Some(q) => eprintln!(
                "Mirror scan: {files_matched} files fuzzy-matching '{q}' ({total_mb:.2} MB across {dirs_visited} dirs)"
            ),
            None => eprintln!(
                "Mirror scan: {files_matched} files ({total_mb:.2} MB across {dirs_visited} dirs)"
            ),
        }
    }

    // 3. Separate skipped (incremental sync), dry-run, small files, and large files
    let mut small_queue: Vec<PlannedFile> = Vec::new();
    let mut large_files: Vec<PlannedFile> = Vec::new();
    let mut files_skipped = 0usize;

    for pf in planned {
        let local_path = local_root.join(&pf.rel_path);
        let already_synced = if !mcfg.overwrite {
            match std::fs::metadata(&local_path) {
                Ok(meta) if meta.is_file() && pf.size > 0 && meta.len() == pf.size => true,
                _ => false,
            }
        } else {
            false
        };

        if mcfg.dry_run {
            let status = if already_synced { "SKIP" } else { "GET " };
            let score_str = pf
                .fuzzy_score
                .map(|s| format!(" [score {s}]"))
                .unwrap_or_default();
            println!(
                "  [{status}] {:9.2} MB  {}{}",
                pf.size as f64 / 1e6,
                pf.rel_path,
                score_str
            );
            if already_synced {
                files_skipped += 1;
            }
            continue;
        }

        if already_synced {
            files_skipped += 1;
            continue;
        }

        if let Some(parent) = local_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }

        if pf.size >= LARGE_FILE_THRESHOLD {
            large_files.push(pf);
        } else {
            small_queue.push(pf);
        }
    }

    if mcfg.dry_run {
        return Ok(MirrorStats {
            files_matched,
            files_downloaded: 0,
            files_skipped,
            files_failed: 0,
            bytes_downloaded: 0,
            elapsed: t_start.elapsed(),
            throughput_mbps: 0.0,
        });
    }

    let bytes_downloaded = Arc::new(AtomicU64::new(0));
    let files_downloaded = Arc::new(AtomicUsize::new(0));
    let files_failed = Arc::new(AtomicUsize::new(0));

    // 4. Tier-1: Download small/medium files concurrently over persistent warm sessions!
    if !small_queue.is_empty() {
        let jobs = mcfg.parallel_files.max(1).min(small_queue.len());
        let work = Arc::new(Mutex::new(VecDeque::from(small_queue)));
        let mut handles = Vec::with_capacity(jobs);

        for _ in 0..jobs {
            let work_c = work.clone();
            let root_c = root_url.clone();
            let local_root_c = local_root.to_path_buf();
            let cfg_c = cfg.clone();
            let sftp_c = sftp_opts.clone();
            let bytes_c = bytes_downloaded.clone();
            let ok_c = files_downloaded.clone();
            let err_c = files_failed.clone();
            let quiet = mcfg.quiet;

            handles.push(thread::spawn(move || {
                let mut sess = match WarmSession::connect(&root_c, ftp_addr, &cfg_c, &sftp_c) {
                    Ok(s) => s,
                    Err(_) => return, // server cap hit; other warm workers absorb queue!
                };
                loop {
                    let next = { work_c.lock().unwrap().pop_front() };
                    let Some(pf) = next else {
                        break;
                    };
                    let dst = local_root_c.join(&pf.rel_path);
                    match sess.download_small_file(&pf.remote_path, &dst) {
                        Ok(n) => {
                            bytes_c.fetch_add(n, Ordering::Relaxed);
                            let done_cnt = ok_c.fetch_add(1, Ordering::Relaxed) + 1;
                            if !quiet {
                                eprintln!(
                                    "  [ok #{done_cnt}] {:7.2} MB  {}",
                                    n as f64 / 1e6,
                                    pf.rel_path
                                );
                            }
                        }
                        Err(e) => {
                            err_c.fetch_add(1, Ordering::Relaxed);
                            if !quiet {
                                eprintln!("  [FAIL] {} — {e}", pf.rel_path);
                            }
                        }
                    }
                }
                sess.close();
            }));
        }

        for h in handles {
            let _ = h.join();
        }
    }

    // 5. Tier-2: Download large files (>= 16 MiB) using our full multi-connection parallel engine!
    for pf in large_files {
        let mut file_url = root_url.clone();
        file_url.path = pf.remote_path.clone();
        let dst = local_root.join(&pf.rel_path);
        if !mcfg.quiet {
            eprintln!(
                "  [parallel] {:.2} MB  {}",
                pf.size as f64 / 1e6,
                pf.rel_path
            );
        }
        let mut file_cfg = cfg.clone();
        file_cfg.quiet = mcfg.quiet;
        let res = if file_url.is_sftp() {
            sftp::download(&[file_url], &dst, &file_cfg, sftp_opts)
        } else {
            engine::download(&[file_url], &dst, &file_cfg)
        };
        match res {
            Ok(st) => {
                bytes_downloaded.fetch_add(st.bytes, Ordering::Relaxed);
                files_downloaded.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
                files_failed.fetch_add(1, Ordering::Relaxed);
                if !mcfg.quiet {
                    eprintln!("  [FAIL] {} — {e}", pf.rel_path);
                }
            }
        }
    }

    let elapsed = t_start.elapsed();
    let total_bytes = bytes_downloaded.load(Ordering::Relaxed);
    let secs = elapsed.as_secs_f64().max(1e-9);

    Ok(MirrorStats {
        files_matched,
        files_downloaded: files_downloaded.load(Ordering::Relaxed),
        files_skipped,
        files_failed: files_failed.load(Ordering::Relaxed),
        bytes_downloaded: total_bytes,
        elapsed,
        throughput_mbps: (total_bytes as f64 / 1e6) / secs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys;

    #[test]
    fn mirror_and_fuzzy_match_sftp_directory_tree() {
        let subsys = "/usr/libexec/sftp-server";
        if !Path::new(subsys).exists() {
            return;
        }
        let base = std::env::temp_dir().join(format!("rustftp_mirror_test_{}", std::process::id()));
        let remote_root = base.join("remote");
        let sub_a = remote_root.join("releases/v1");
        let sub_b = remote_root.join("docs");
        let _ = std::fs::create_dir_all(&sub_a);
        let _ = std::fs::create_dir_all(&sub_b);

        std::fs::write(sub_a.join("alpine-extended-3.24.iso"), vec![0xABu8; 512 * 1024]).unwrap();
        std::fs::write(sub_a.join("alpine-standard-3.24.iso"), vec![0xCDu8; 256 * 1024]).unwrap();
        std::fs::write(sub_b.join("README.md"), b"hello rustftp mirror").unwrap();
        let episodes = base.join("episodes");
        std::fs::create_dir_all(&episodes).unwrap();
        std::fs::write(episodes.join("White.Collar.S01E12.Bottlenecked.mkv"), b"episode 12").unwrap();
        std::fs::write(episodes.join("White.Collar.S01E13.Front.Man.mkv"), b"episode 13").unwrap();

        let opts = SftpOptions {
            direct_subsystem: Some(subsys.to_string()),
            ..Default::default()
        };
        let mut cfg = TransferConfig::default();
        cfg.quiet = true;
        cfg.connections = 4;

        // 1. Test fuzzy candidate resolution for `get --fuzzy`
        let fuzzy_url =
            FtpUrl::parse(&format!("sftp://local{}/alpext324", sub_a.display())).unwrap();
        let (_, cands) = resolve_fuzzy_candidates(&fuzzy_url, None, false, &cfg, &opts).unwrap();
        assert!(!cands.is_empty());
        assert_eq!(cands[0].entry.name, "alpine-extended-3.24.iso");

        // 2. Test full recursive mirror
        let local_full = base.join("local_full");
        let root_url = FtpUrl::parse(&format!("sftp://local{}", remote_root.display())).unwrap();
        let mut mcfg = MirrorConfig::default();
        mcfg.quiet = true;
        let st = mirror_directory(&root_url, &local_full, &cfg, &opts, &mcfg).unwrap();
        assert_eq!(st.files_matched, 3);
        assert_eq!(st.files_downloaded, 3);
        assert_eq!(st.files_failed, 0);
        assert_eq!(
            sys::sha256_file(&local_full.join("releases/v1/alpine-extended-3.24.iso")).unwrap(),
            sys::sha256_file(&sub_a.join("alpine-extended-3.24.iso")).unwrap()
        );

        // 3. Re-running mirror skips already-synced files
        let st2 = mirror_directory(&root_url, &local_full, &cfg, &opts, &mcfg).unwrap();
        assert_eq!(st2.files_skipped, 3);
        assert_eq!(st2.files_downloaded, 0);

        // 4. Test fuzzy-filtered mirror (`--match "ext iso"`)
        let local_filt = base.join("local_filt");
        mcfg.fuzzy_filter = Some("ext iso".to_string());
        let st3 = mirror_directory(&root_url, &local_filt, &cfg, &opts, &mcfg).unwrap();
        assert_eq!(st3.files_matched, 1);
        assert_eq!(st3.files_downloaded, 1);
        assert!(local_filt.join("releases/v1/alpine-extended-3.24.iso").exists());
        assert!(!local_filt.join("docs/README.md").exists());

        // Episode identifiers select literal matches without losing fuzzy-only queries.
        let episode_url = FtpUrl::parse(&format!("sftp://local{}", episodes.display())).unwrap();
        let local_episode = base.join("local_episode");
        mcfg.fuzzy_filter = Some("s01e12".to_string());
        let st4 = mirror_directory(&episode_url, &local_episode, &cfg, &opts, &mcfg).unwrap();
        assert_eq!(st4.files_matched, 1);
        assert!(local_episode.join("White.Collar.S01E12.Bottlenecked.mkv").exists());
        assert!(!local_episode.join("White.Collar.S01E13.Front.Man.mkv").exists());

        let local_identifier_typo = base.join("local_identifier_typo");
        mcfg.fuzzy_filter = Some("s01e1z".to_string());
        let st_typo = mirror_directory(&episode_url, &local_identifier_typo, &cfg, &opts, &mcfg).unwrap();
        assert!(st_typo.files_matched > 0);
        assert!(local_identifier_typo.join("White.Collar.S01E12.Bottlenecked.mkv").exists());

        let local_typo = base.join("local_typo");
        mcfg.fuzzy_filter = Some("bottleneked".to_string());
        let st5 = mirror_directory(&episode_url, &local_typo, &cfg, &opts, &mcfg).unwrap();
        assert_eq!(st5.files_matched, 1);
        assert!(local_typo.join("White.Collar.S01E12.Bottlenecked.mkv").exists());

        let _ = std::fs::remove_dir_all(&base);
    }
}
