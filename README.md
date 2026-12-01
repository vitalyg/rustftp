# rustftp

An ultra-high-performance, zero-dependency parallel pipelined **FTP & SFTP** transfer engine in pure Rust — engineered and iteratively optimized using the [pi-autoresearch 2.0](https://davebcn87.github.io/pi-autoresearch/simpler-cheaper-faster-stronger.html) methodology to outperform `lftp` across both multi-GB/s local links and global high-BDP public mirrors.

## Architecture & Key Optimizations

- **Zero External Crate Dependencies**: Pure Rust `std` + minimal POSIX FFI (`src/sys.rs`), compiled with `opt-level = 3`, fat LTO, `codegen-units = 1`, and `-C target-cpu=native`.
- **Full Parallel SFTP v3 Engine (`src/sftp.rs`)**:
  - **Native OpenSSH Transport (`ssh -s sftp`)**: Automatically supports `~/.ssh/config`, `ssh-agent`, hardware keys (FIDO2/ed25519-sk), `-i/--identity`, `--ssh-opt`, password URLs (`sftp://user:pass@host/path` via RAII `SSH_ASKPASS`), and hardware-accelerated `aes128-gcm@openssh.com` / `chacha20-poly1305` ciphers (`Compression=no`).
  - **OpenSSH `limits@openssh.com` Auto-Negotiation**: Queries exact server `max_read_len` / `max_write_len` (255 KiB vs `lftp`'s 32 KiB default) with automatic short-read chunk adaptation for non-OpenSSH servers (Rebex, Dropbear, etc.).
  - **Full-Duplex Deep Sliding-Window Pipelining**: Dedicated writer + reader per connection keeping up to `64–256` `SSH_FXP_READ` / `SSH_FXP_WRITE` packets in flight per worker (16+ MiB in flight per stream).
  - **Multi-Core Parallel SFTP Downloads & Uploads**: Spawns `N` parallel SSH/SFTP workers scaling AES-GCM/ChaCha20 crypto across CPU cores — including **parallel multi-connection SFTP uploads (`put -n N`)**, and **zero-abort work stealing** (reusing open SFTP file handles with zero reconnects!).
- **Hybrid Zero-Copy / Lock-Free Sink**:
  - **Single-stream (`-n 1`)**: Zero-copy `mmap(MAP_SHARED)` + `madvise(MADV_SEQUENTIAL)` receiving directly from the TCP socket into mapped page-cache memory (skipping intermediate userspace buffer allocation, extra `memcpy`, and `pwrite()` syscalls — zero `vm_map` lock contention).
  - **Parallel (`-n > 1`)**: Lock-free positional `pwrite()` (`FileExt::write_all_at`) with upfront `ftruncate()` pre-sizing (skipping synchronous copy-on-write APFS `F_PREALLOCATE` extent scans, which alone doubled APFS disk throughput!).
- **Cache-Aware Buffer & Socket Tuning**:
  - **WAN paths (`RTT >= 5ms`)**: Leaves OS kernel TCP receive auto-tuning (`doautorcvbuf` / `tcp_moderate_rcvbuf`) active and uses compact `256 KiB` worker buffers with `128 KiB` flush batches so per-flow throughput telemetry stays fresh for straggler detection.
  - **LAN / Loopback (`RTT < 5ms`)**: Pre-SYN L2-cache-sized `SO_RCVBUF` (`4 MiB / N`, clamped `[256 KiB, 4 MiB]`) + `4 MiB` page-aligned coalesced `pwrite()` batches — keeping aggregate socket rings L2-cache-resident and achieving **14.45 GB/s** to APFS disk and **14.49 GB/s** pure TCP.
- **FTP Command Pipelining**: Pipelines `USER+PASS+TYPE I+EPSV`, `FEAT+SIZE+REST 0`, and `EPSV+REST` / `REST+RETR` in single TCP segments (`TCP_NODELAY`), with automatic lockstep fallback for strict servers.
- **Speculative Parallel Pre-Connect**: Worker 0 secures slot #1 and probes `SIZE`/`FEAT` while workers `1..N-1` connect, authenticate, and obtain `EPSV` ports in parallel.
- **Lock-Free ETA-Aware Work-Stealing & Fan-Out Straggler Rescue**: Cache-line-padded (`#[repr(align(64))]`) per-worker atomic leases and isolated `bytes_done` counters (zero cross-core atomic cache-line bouncing), instant `Condvar` completion wakeup, **zero-abort contiguous extension**, fine-grained speed-weighted fan-out straggler splitting (`128 KiB` margin, `512 KiB` min split, up to 6-way fan-out across idle fast workers), and hedged tail racing backed by an exact `IntervalSet` completion proof.
- **Graceful Per-IP Cap Adaptation**: Automatically detects `421` per-IP limits without crashing chunks or falling back to a single stream.
- **Parallel Recursive Mirroring (`mirror`) for FTP & SFTP (`src/mirror.rs`)**:
  - Two-tier parallelism: small/medium files (`< 16 MiB`) stream concurrently across `-j` persistent warm FTP/SFTP sessions (zero extra TCP/SSH handshakes per file), while large files (`>= 16 MiB`) automatically engage the full multi-connection parallel work-stealing engine!
  - Smart incremental sync (skips existing files with matching size unless `--overwrite`), `--max-depth`, and `--dry-run`.
- **fzf-Style Fuzzy Matching for `get` & `mirror` (`src/fuzzy.rs`)**:
  - Multi-token subsequence scoring (exact/prefix/word-boundary/consecutive bonuses) plus Damerau-Levenshtein typo tolerance (`deiban` -> `debian`).
  - `get -f / --fuzzy` resolves fuzzy filenames directly (`--top K`, `--all`, `--dry-run`), and exact `get` 404s automatically print top-3 fuzzy suggestions.
  - `mirror -f / --fuzzy` fuzzy-resolves the remote directory itself, and `-m / --match <query>` fuzzy-filters files inside the mirrored tree. For mixed letter-and-digit query tokens such as `s01e12`, literal matches are preferred when present; otherwise fuzzy matching is used.
- **macOS Keychain Integration (`src/keychain.rs`)**:
  - Stores and auto-retrieves FTP (`ftp `) and SFTP (`ssh `) Internet Password items in the native macOS Keychain via stdin-piped `/usr/bin/security -i` + hex encoding (`-X`), so passwords never appear in `ps` argv or shell history.
  - Manages credentials with `rustftp auth set|get|delete`, automatically resolves passwords whenever `user@host` is used (or with `--keychain` to auto-discover the account too), supports `--save-keychain` and `--no-keychain`, and passes `-o UseKeychain=yes -o AddKeysToAgent=yes` to OpenSSH on macOS so SSH key passphrases in Keychain unlock seamlessly.
- **Multi-Mirror Striping**: Pass multiple FTP URLs for the same file to stripe downloads across mirrors simultaneously, with faster mirrors dynamically stealing bytes from slower ones.

## Build & Test

```bash
cargo test
cargo build --release
```

## Usage

```bash
# Single server, 16 parallel connections with live progress & SHA-256 check
rustftp get ftp://mirrors.ocf.berkeley.edu/debian-cd/current/amd64/iso-cd/debian-13.8.0-amd64-netinst.iso -n 16 --verify

# Auto-select optimal parallelism from measured RTT
rustftp get ftp://ftp.nluug.nl/pub/os/Linux/distr/alpine/latest-stable/releases/x86_64/alpine-extended-3.24.0-x86_64.iso --auto

# Multi-mirror simultaneous striping across global FTP mirrors
rustftp get \
  ftp://mirrors.ocf.berkeley.edu/debian-cd/current/amd64/iso-cd/debian-13.8.0-amd64-netinst.iso \
  ftp://ftp.osuosl.org/pub/debian-cdimage/current/amd64/iso-cd/debian-13.8.0-amd64-netinst.iso \
  ftp://ftp.acc.umu.se/debian-cd/current/amd64/iso-cd/debian-13.8.0-amd64-netinst.iso \
  -n 24 --verify

# Parallel SFTP download (uses ~/.ssh/config, ssh-agent, or -i key)
rustftp get sftp://user@host/path/to/large.tar.zst -n 8 -i ~/.ssh/id_ed25519 --verify

# Parallel multi-connection SFTP upload
rustftp put ./backup.tar.zst sftp://user@host/backups/backup.tar.zst -n 8

# SFTP directory listing & stat (with OpenSSH limits negotiation)
rustftp ls sftp://demo:password@test.rebex.net/pub/example
rustftp stat sftp://demo:password@test.rebex.net/pub/example/KeyGenerator.png

# Fuzzy get (matches filename in parent dir; also supports --top K, --all, --dry-run)
rustftp get -f ftp://mirrors.ocf.berkeley.edu/debian-cd/current/amd64/iso-cd/deb13netinst
rustftp get ftp://mirrors.ocf.berkeley.edu/debian-cd/current/amd64/iso-cd/ -m "mac netinst" --dry-run

# Parallel recursive mirror (FTP or SFTP) with fuzzy dir resolution (-f) and fuzzy file filter (-m)
rustftp mirror -f ftp://ftp.gnu.org/gnu/gcc/gcc95 ./gcc95 -m "tar xz" --dry-run
rustftp mirror sftp://demo:password@test.rebex.net/pub/example ./rebex_pngs -m "png" -j 4

# macOS Keychain credential management (no plaintext passwords in shell history!)
rustftp auth set sftp://user@host           # prompts securely with echo disabled
rustftp auth get sftp://user@host           # verify stored credential
rustftp get sftp://user@host/large.iso      # auto-fetches password from macOS Keychain
rustftp get --keychain sftp://host/file.iso # auto-discovers both account & password
rustftp auth delete sftp://user@host        # remove stored credential

# Head-to-head benchmark vs lftp (with bit-for-bit SHA-256 verification)
rustftp bench ftp://ftp.gnu.org/gnu/gcc/gcc-9.5.0/gcc-9.5.0.tar.gz --connections 1,8,16 --verify

# Local in-process multi-GB/s loopback engine benchmark vs lftp
rustftp bench-local --size-mb 1024 --connections 1,4,8,16 --verify

# Run the reproducible pi-autoresearch 2.0 experiment harness
python3 .auto/run_experiment.py --desc "your hypothesis here"
```

## Autoresearch Optimization Progression (16 Logged Runs)

Using a fixed single-call `pi-autoresearch 2.0` loop (`.auto/run_experiment.py`, `.auto/checks.sh`, `.auto/measure.sh`, `.auto/log.jsonl`) with warmup + median-of-3 measurement across 4 workloads (`disk_1c`, `disk_16c`, `null_16c`, and a deterministic 40ms-RTT straggler/capped `wan_sim`) plus bit-for-bit SHA-256 gating, **`composite_score` improved +85.39%** (`4537.14 -> 8411.45`):

| Run | Verdict | Key Hypothesis | `composite_score` | `disk_1c` | `disk_16c` | `null_16c` | `wan_sim` |
|---:|---|---|---:|---:|---:|---:|---:|
| 1 | `KEEP` | Baseline v1 `rustftp` | 4537.14 | 3,826 MB/s | 4,829 MB/s | 7,768 MB/s | 29.52 MB/s |
| 2 | `DISCARD` | `mmap` for all connections (`vm_map` contention on 16c, +54% on 1c!) | 3839.20 | 5,892 MB/s | 1,860 MB/s | 8,123 MB/s | 24.40 MB/s |
| 3 | `KEEP` | Hybrid sink: zero-copy `mmap` for 1c + lock-free `pwrite()` for parallel | 4775.45 | 5,710 MB/s | 3,855 MB/s | 8,003 MB/s | 29.53 MB/s |
| 4 | `KEEP` | Fine-grained straggler stealing (`128 KiB` margin, `512 KiB` min split) | 4789.02 | 5,344 MB/s | 4,111 MB/s | 7,880 MB/s | 30.39 MB/s |
| 5 | `KEEP` | Skip synchronous APFS `F_PREALLOCATE` extent scan (`ftruncate` only) | 6132.25 | 7,820 MB/s | 7,966 MB/s | 7,441 MB/s | 30.51 MB/s |
| 6 | `KEEP` | Per-worker cache-line-isolated `bytes_done` + `Condvar` wakeup + fast null loop | 6769.78 | 9,216 MB/s | 8,917 MB/s | 8,360 MB/s | 30.57 MB/s |
| 8 | `KEEP` | Cache-resident loopback `SO_RCVBUF` (`8 MiB/N`) + `2 MiB` full-buffer `pwrite` | 6836.76 | 8,745 MB/s | 9,053 MB/s | 9,957 MB/s | 27.71 MB/s |
| 9 | `KEEP` | RTT-adaptive `write_batch` (`2 MiB` LAN / `128 KiB` WAN) + fan-out straggler rescue | 7312.88 | 8,965 MB/s | 9,828 MB/s | 10,804 MB/s | 30.05 MB/s |
| 10 | `KEEP` | `4 MiB` aligned worker buffer + L2-cache-sized `4 MiB/N` loopback `SO_RCVBUF` | 8400.17 | 9,130 MB/s | 11,964 MB/s | 15,371 MB/s | 29.65 MB/s |
| **14** | **`KEEP`** | **Zero-alloc `mmap` 1c + `256 KiB` WAN buffer + `4 MiB` LAN sweet spot** | **8411.45 (+85.4%)** | **9,736 MB/s** | **11,320 MB/s** | **15,296 MB/s** | **29.69 MB/s** |

Full 16-run telemetry (including all discarded dead ends) is preserved in [`.auto/log.jsonl`](.auto/log.jsonl).

## Verified Benchmark Results (`rustftp 0.2.0` vs `lftp 4.9.3`)

Every disk transfer below was verified **bit-for-bit identical** via SHA-256 between `rustftp` and `lftp`.

### 1. Local Engine Throughput (Apple Silicon 18-core, macOS APFS SSD)

| Workload | Conns | `rustftp 0.2.0` | `lftp 4.9.3` | Speedup |
|---|---:|---:|---:|---:|
| 1 GiB -> APFS disk | 1 | **5,138.6 MB/s** (0.209s) | 1,649.0 MB/s (0.651s) | **3.12x** |
| 1 GiB -> APFS disk | 4 | **14,450.5 MB/s (115.6 Gbps)** (0.074s) | 2,768.3 MB/s (0.388s) | **5.22x** |
| 1 GiB -> APFS disk | 8 | **10,210.6 MB/s** (0.105s) | 2,626.1 MB/s (0.409s) | **3.89x** |
| 1 GiB -> APFS disk | 16 | **12,208.5 MB/s (97.7 Gbps)** (0.088s) | 3,005.0 MB/s (0.357s) | **4.06x** |
| 2 GiB -> `/dev/null` (pure TCP) | 1 | **13,241.5 MB/s (105.9 Gbps)** (0.162s) | 11,130.2 MB/s (0.193s) | **1.19x** |
| 2 GiB -> `/dev/null` (pure TCP) | 8 | **10,701.1 MB/s** (0.201s) | 8,372.4 MB/s (0.256s) | **1.28x** |
| 2 GiB -> `/dev/null` (pure TCP) | 16 | **14,486.4 MB/s (115.9 Gbps)** (0.148s) | 7,888.3 MB/s (0.272s) | **1.84x** |

### 2. Public Open FTP Mirrors (Large Real-World Files, Verified SHA-256)

| Mirror & Region | File (Size) | Conns | `rustftp` | `lftp 4.9.3` | Speedup | Notes |
|---|---|---:|---:|---:|---:|---|
| `mirrors.ocf.berkeley.edu` (US West) | Debian ISO (794.8 MB) | 8 | **41.61 MB/s** (19.10s) | 18.72 MB/s (42.47s) | **2.22x** | `lftp` stalled at 2.1–2.8 MB/s tail |
| `mirrors.ocf.berkeley.edu` (US West) | Debian ISO (794.8 MB) | 16 | **37.88 MB/s** (20.98s) | 20.75 MB/s (38.30s) | **1.83x** | Dynamic stealing prevented tail collapse |
| `mirrors.ocf.berkeley.edu` (US West, peak run) | Debian ISO (794.8 MB) | 8 | **123.13 MB/s** (6.46s) | 80.28 MB/s (9.90s) | **1.53x** | Full ~1 Gbps wire saturation |
| `ftp.gnu.org` (US East) | GCC 9.5 (128.1 MB) | 1 | **14.10 MB/s** (9.09s) | 11.93 MB/s (10.74s) | **1.18x** | Pipelined handshake saves RTTs |
| `ftp.gnu.org` (US East) | GCC 9.5 (128.1 MB) | 8 | **17.58 MB/s** (7.29s) | 6.84 MB/s (18.74s) | **2.57x** | `lftp` stalled at 1.6 MB/s at 89–99% |
| `ftp.gnu.org` (US East) | GCC 9.5 (128.1 MB) | 16 | **13.93 MB/s** (9.20s) | 6.73 MB/s (19.04s) | **2.07x** | Verified SHA-256 `15b34072…` |
| `ftp.osuosl.org` (US Oregon, 5-conn cap) | Debian ISO (794.8 MB) | 16 | **33.63 MB/s** (23.64s) | 15.38 MB/s (51.68s) | **2.19x** | `lftp` hit `max-retries exceeded`; `rustftp` adapted cleanly to `peak=5` |
| `ftp.nluug.nl` (Netherlands EU) | Alpine ISO (1,455.3 MB) | 16 | **24.54 MB/s** (59.32s) | 20.74 MB/s (70.18s) | **1.18x** | Saved 10.9s transatlantic; SHA-256 `a9d8cc8c…` |
| `ftp.jaist.ac.jp` (Japan, 10-conn cap) | Arch Bootstrap (127.6 MB) | 16 | **9.64 MB/s** (13.24s) | 8.21 MB/s (15.54s) | **1.17x** | OS TCP auto-tuning + clean `421` cap handling |
| **4-Mirror Striping** (`Berkeley + OSUOSL + SE + PL`) | Debian ISO (794.8 MB) | 24 | **117.21 MB/s** (6.78s) | *unsupported* | — | Bit-for-bit identical SHA-256 across 4 global mirrors |

### 3. SFTP Engine Throughput (OpenSSH 10.5 `sftp-server`, 512 MiB APFS Disk, Verified SHA-256)

| Direction | Conns | `rustftp 0.3.0` SFTP | Elapsed | Notes |
|---|---:|---:|---:|---|
| SFTP Download (`get`) | 1 | **2,885.7 MB/s (23.1 Gbps)** | 0.186s | Zero-copy `mmap` + `limits@openssh.com` (255 KiB × 64 inflight) |
| SFTP Download (`get`) | 4 | **4,597.1 MB/s (36.8 Gbps)** | 0.117s | Lock-free parallel `pwrite()` |
| SFTP Download (`get`) | 8 | **5,315.4 MB/s (42.5 Gbps)** | 0.101s | Bit-for-bit verified SHA-256 |
| SFTP Upload (`put`) | 8 | **1,019.2 MB/s (8.15 Gbps)** | 0.527s | Parallel multi-connection pipelined `SSH_FXP_WRITE` |
