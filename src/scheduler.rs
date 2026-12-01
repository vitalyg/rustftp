use std::sync::{Condvar, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const ALIGN_BYTES: u64 = 64 * 1024; // 64 KiB boundary alignment for optimal page-cache & NVMe writes

/// Cache-line padded per-worker atomic lease state.
/// The hot network/disk loop ONLY touches these atomics (zero mutexes, zero cross-core bouncing!).
#[repr(align(64))]
pub struct WorkerSlot {
    pub active: AtomicBool,
    pub start: AtomicU64,
    pub cursor: AtomicU64,
    pub end: AtomicU64,
    pub bytes_done: AtomicU64,
    pub rate_bps: AtomicU64,
    pub last_progress_ms: AtomicU64,
    pub is_hedge: AtomicBool,
    pub hedge_target: AtomicUsize,
}

impl WorkerSlot {
    fn new() -> Self {
        Self {
            active: AtomicBool::new(false),
            start: AtomicU64::new(0),
            cursor: AtomicU64::new(0),
            end: AtomicU64::new(0),
            bytes_done: AtomicU64::new(0),
            rate_bps: AtomicU64::new(0),
            last_progress_ms: AtomicU64::new(0),
            is_hedge: AtomicBool::new(false),
            hedge_target: AtomicUsize::new(usize::MAX),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkLease {
    pub start: u64,
    pub end: u64,
    pub is_hedge: bool,
    pub hedge_target: usize,
}

/// Exact merged set of completed byte intervals `[start, end)`.
/// Guarantees mathematical bit-exactness: completion occurs iff `[0, file_size)` is fully covered.
#[derive(Default, Debug)]
struct IntervalSet {
    intervals: Vec<(u64, u64)>,
}

impl IntervalSet {
    fn add(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        self.intervals.push((start, end));
        self.intervals.sort_unstable_by_key(|&(s, _)| s);
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(self.intervals.len());
        for (s, e) in self.intervals.drain(..) {
            if let Some(last) = merged.last_mut() {
                if s <= last.1 {
                    last.1 = last.1.max(e);
                    continue;
                }
            }
            merged.push((s, e));
        }
        self.intervals = merged;
    }

    fn is_complete(&self, total: u64) -> bool {
        if total == 0 {
            return true;
        }
        self.intervals.len() == 1 && self.intervals[0] == (0, total)
    }

    fn covered_bytes(&self) -> u64 {
        self.intervals.iter().map(|&(s, e)| e - s).sum()
    }
}

struct Inner {
    /// Unassigned intervals sorted by start offset.
    unassigned: Vec<(u64, u64)>,
    completed: IntervalSet,
    fatal_error: Option<String>,
}

pub struct WorkScheduler {
    pub file_size: u64,
    pub min_split_bytes: u64,
    pub steal_margin: u64,
    pub min_steal_eta_secs: f64,
    pub rtt_ms: f64,
    pub slots: Vec<WorkerSlot>,
    inner: Mutex<Inner>,
    done_cv: Condvar,
    pub started_at: Instant,
    /// Number of dynamic work steals performed (telemetry).
    pub steals_count: AtomicUsize,
    /// Number of zero-abort contiguous extensions performed (telemetry).
    pub extensions_count: AtomicUsize,
    /// Number of hedged tail races launched (telemetry).
    pub hedges_count: AtomicUsize,
    /// Active connected workers count.
    pub active_workers: AtomicUsize,
    /// Peak concurrent workers achieved.
    pub peak_workers: AtomicUsize,
    /// Server-imposed cap discovered via 421 responses.
    pub server_cap_hit: AtomicBool,
    /// Done flag for fast lock-free polling.
    pub done: AtomicBool,
}

impl WorkScheduler {
    pub fn new(
        file_size: u64,
        num_workers: usize,
        min_split_bytes: u64,
        _buf_size: usize,
        rtt_ms: f64,
    ) -> Self {
        let num_workers = num_workers.max(1);
        // pwrite() workers clamp writes against slot.end before every flush, so a 128 KiB
        // safety margin prevents overlap while allowing fine-grained straggler splitting!
        let steal_margin = 128 * 1024;
        let min_split_bytes = min_split_bytes.min(512 * 1024).max(steal_margin * 2);
        // Never waste a steal on a victim that will finish before a new TCP+FTP stream can ramp up!
        let min_steal_eta_secs = ((rtt_ms * 3.5) / 1000.0).max(0.18);

        let mut unassigned = Vec::new();
        if file_size > 0 {
            // Partition into N aligned initial chunks so every worker starts immediately
            // with zero overlap and zero mid-transfer aborts in the balanced case.
            let initial_chunks = num_workers.min(((file_size + ALIGN_BYTES - 1) / ALIGN_BYTES) as usize).max(1);
            let raw_chunk = file_size / initial_chunks as u64;
            let aligned_chunk = ((raw_chunk + ALIGN_BYTES - 1) / ALIGN_BYTES) * ALIGN_BYTES;
            let mut offset = 0u64;
            for i in 0..initial_chunks {
                if offset >= file_size {
                    break;
                }
                let end = if i + 1 == initial_chunks {
                    file_size
                } else {
                    (offset + aligned_chunk).min(file_size)
                };
                if end > offset {
                    unassigned.push((offset, end));
                }
                offset = end;
            }
        }

        let slots = (0..num_workers).map(|_| WorkerSlot::new()).collect();
        let done = file_size == 0;

        Self {
            file_size,
            min_split_bytes,
            steal_margin,
            min_steal_eta_secs,
            rtt_ms,
            slots,
            inner: Mutex::new(Inner {
                unassigned,
                completed: IntervalSet::default(),
                fatal_error: None,
            }),
            done_cv: Condvar::new(),
            started_at: Instant::now(),
            steals_count: AtomicUsize::new(0),
            extensions_count: AtomicUsize::new(0),
            hedges_count: AtomicUsize::new(0),
            active_workers: AtomicUsize::new(0),
            peak_workers: AtomicUsize::new(0),
            server_cap_hit: AtomicBool::new(false),
            done: AtomicBool::new(done),
        }
    }

    #[inline]
    pub fn elapsed_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64
    }

    pub fn note_worker_online(&self) {
        let cur = self.active_workers.fetch_add(1, Ordering::Relaxed) + 1;
        let mut peak = self.peak_workers.load(Ordering::Relaxed);
        while cur > peak {
            match self.peak_workers.compare_exchange_weak(
                peak,
                cur,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(p) => peak = p,
            }
        }
    }

    pub fn note_worker_offline(&self) {
        self.active_workers.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn set_fatal_error(&self, msg: String) {
        let mut inner = self.inner.lock().unwrap();
        if inner.fatal_error.is_none() {
            inner.fatal_error = Some(msg);
        }
        self.done.store(true, Ordering::Release);
        self.done_cv.notify_all();
    }

    pub fn take_fatal_error(&self) -> Option<String> {
        self.inner.lock().unwrap().fatal_error.clone()
    }

    /// FAST PATH: When a worker reaches its current `end` on a warm TCP stream,
    /// check if the immediately adjacent range `[at_offset, next_end)` is sitting in
    /// `unassigned`. If so, atomically extend `slot.end` and KEEP STREAMING with ZERO abort!
    pub fn try_extend_contiguous(&self, slot_id: usize, at_offset: u64) -> Option<u64> {
        if self.done.load(Ordering::Acquire) || at_offset >= self.file_size {
            return None;
        }
        let mut inner = self.inner.lock().unwrap();
        if inner.fatal_error.is_some() {
            return None;
        }
        if let Some(pos) = inner.unassigned.iter().position(|&(s, _)| s == at_offset) {
            let (_, next_end) = inner.unassigned.remove(pos);
            let slot = &self.slots[slot_id];
            // Record completed portion up to at_offset
            let prev_start = slot.start.load(Ordering::Relaxed);
            inner.completed.add(prev_start, at_offset);
            slot.start.store(at_offset, Ordering::Relaxed);
            slot.end.store(next_end, Ordering::Release);
            self.extensions_count.fetch_add(1, Ordering::Relaxed);
            return Some(next_end);
        }
        None
    }

    /// Commit completed progress `[start, written_pos)` and return any unfinished
    /// remainder `[written_pos, lease_end)` back to `unassigned` (for non-hedge slots).
    pub fn release_slot(&self, slot_id: usize, written_pos: u64) {
        let slot = &self.slots[slot_id];
        if !slot.active.swap(false, Ordering::AcqRel) {
            return;
        }
        let start = slot.start.load(Ordering::Acquire);
        let end = slot.end.load(Ordering::Acquire);
        let is_hedge = slot.is_hedge.load(Ordering::Acquire);
        let hedge_target = slot.hedge_target.load(Ordering::Acquire);

        let mut inner = self.inner.lock().unwrap();
        if written_pos > start {
            inner.completed.add(start, written_pos.min(end));
        }
        // If a hedge worker beat the original stalled worker, shrink the victim's end so it stops!
        if is_hedge && written_pos >= end && hedge_target < self.slots.len() {
            let victim = &self.slots[hedge_target];
            if victim.active.load(Ordering::Acquire) {
                let v_cur = victim.cursor.load(Ordering::Acquire);
                if v_cur < end {
                    let _ = victim.end.fetch_min(v_cur.max(start), Ordering::AcqRel);
                }
            }
        }
        if !is_hedge && written_pos < end {
            // Re-queue unfinished remainder so another worker completes it immediately.
            push_unassigned(&mut inner.unassigned, (written_pos.max(start), end));
        }
        if inner.completed.is_complete(self.file_size) {
            self.done.store(true, Ordering::Release);
            self.done_cv.notify_all();
        }
    }

    /// Wait up to `max_wait` for either completion or newly unassigned/stealable work.
    /// Wakes instantaneously (<5us) when the last byte completes!
    pub fn wait_briefly(&self, max_wait: Duration) {
        let guard = self.inner.lock().unwrap();
        if self.done.load(Ordering::Acquire) || !guard.unassigned.is_empty() {
            return;
        }
        let _ = self.done_cv.wait_timeout(guard, max_wait).unwrap();
    }

    /// Acquire the next optimal chunk for `slot_id`:
    /// 1. Pop from `unassigned` (first-come order initially, largest when rebalancing).
    /// 2. Speed-weighted ETA-aware dynamic work stealing from the slowest/largest active slot.
    /// 3. Hedged tail racing if a single remaining slot is stalled or tiny tail (< min_split).
    pub fn acquire_work(&self, slot_id: usize) -> Option<ChunkLease> {
        if self.done.load(Ordering::Acquire) {
            return None;
        }

        let now_ms = self.elapsed_ms();
        let my_rate = self.slots[slot_id].rate_bps.load(Ordering::Relaxed);
        let mut inner = self.inner.lock().unwrap();

        if inner.fatal_error.is_some() || inner.completed.is_complete(self.file_size) {
            self.done.store(true, Ordering::Release);
            return None;
        }

        // 1. Check unassigned queue first.
        if !inner.unassigned.is_empty() {
            // Pop front on initial ramp-up (keeps chunk 0 on worker 0, sequential layout),
            // or pop largest if fragmented.
            let (s, e) = if inner.completed.covered_bytes() == 0 {
                inner.unassigned.remove(0)
            } else {
                let (best_idx, _) = inner
                    .unassigned
                    .iter()
                    .enumerate()
                    .max_by_key(|&(_, &(s, e))| e - s)
                    .unwrap();
                inner.unassigned.remove(best_idx)
            };
            self.activate_slot(slot_id, s, e, false, usize::MAX, now_ms);
            return Some(ChunkLease {
                start: s,
                end: e,
                is_hedge: false,
                hedge_target: usize::MAX,
            });
        }

        // 2. Dynamic ETA-aware Work Stealing from active slots!
        let mut best_victim: Option<(usize, f64, u64, u64, u64)> = None;
        let mut best_hedge_candidate: Option<(usize, u64, u64, u64)> = None;
        let mut active_hedges = 0usize;

        for (i, slot) in self.slots.iter().enumerate() {
            if i == slot_id || !slot.active.load(Ordering::Acquire) {
                continue;
            }
            if slot.is_hedge.load(Ordering::Acquire) {
                active_hedges += 1;
                continue;
            }
            let cur = slot.cursor.load(Ordering::Acquire);
            let end = slot.end.load(Ordering::Acquire);
            if end <= cur {
                continue;
            }
            let rem = end - cur;
            let rate = slot.rate_bps.load(Ordering::Relaxed);
            let last_ms = slot.last_progress_ms.load(Ordering::Relaxed);
            let stall_ms = now_ms.saturating_sub(last_ms);

            // Compute estimated remaining seconds (higher = better victim to steal from!)
            let eta = if stall_ms > 1200 {
                // Heavily prioritize stalled flows
                1e9 + rem as f64
            } else if rate > 0 {
                rem as f64 / rate as f64
            } else {
                // Just started, give mild priority by remaining bytes
                (rem as f64) / 1_000_000.0
            };

            if rem >= self.min_split_bytes && eta >= self.min_steal_eta_secs {
                if best_victim.map_or(true, |b| eta > b.1) {
                    best_victim = Some((i, eta, cur, end, rate));
                }
            } else if rem >= 64 * 1024 && (stall_ms > 1200 || (rate > 0 && my_rate > rate * 3 && eta >= self.min_steal_eta_secs)) {
                if best_hedge_candidate.map_or(true, |b| rem > b.2 - b.1) {
                    best_hedge_candidate = Some((i, cur, end, stall_ms));
                }
            }
        }

        if let Some((victim_idx, _, v_cur, v_end, v_rate)) = best_victim {
            let victim = &self.slots[victim_idx];
            let rem = v_end.saturating_sub(v_cur);
            if rem >= self.min_split_bytes {
                // Count currently idle online workers so we can fan-out a large slow straggler
                // across multiple idle fast workers at once (eliminating cascading re-steals!).
                let online = self.active_workers.load(Ordering::Relaxed);
                let busy = self
                    .slots
                    .iter()
                    .filter(|s| s.active.load(Ordering::Acquire))
                    .count();
                let idle_helpers = online.saturating_sub(busy).max(1);

                // Speed-weighted split: thief group takes proportion so victim + thieves finish together.
                let group_rate = my_rate.saturating_mul(idle_helpers as u64);
                let fraction = if group_rate > 0 && v_rate > 0 {
                    (group_rate as f64 / (group_rate + v_rate) as f64).clamp(0.25, 0.90)
                } else {
                    0.50
                };
                let stolen_total = ((rem as f64 * fraction) as u64 / ALIGN_BYTES) * ALIGN_BYTES;
                let stolen_total = stolen_total
                    .max(self.steal_margin)
                    .min(rem - self.steal_margin);
                let split_point = v_end - stolen_total;

                if split_point >= v_cur + self.steal_margin && split_point < v_end {
                    // Atomically shrink victim's end!
                    if victim
                        .end
                        .compare_exchange(v_end, split_point, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        self.steals_count.fetch_add(1, Ordering::Relaxed);
                        // Fan-out across up to `idle_helpers` workers when stolen_total is large enough!
                        let max_pieces = (stolen_total / (512 * 1024)) as usize;
                        let pieces = idle_helpers.min(max_pieces).clamp(1, 6);
                        if pieces > 1 {
                            let piece_sz =
                                ((stolen_total / pieces as u64) / ALIGN_BYTES).max(1) * ALIGN_BYTES;
                            let my_end = (split_point + piece_sz).min(v_end);
                            let mut off = my_end;
                            for p in 1..pieces {
                                if off >= v_end {
                                    break;
                                }
                                let p_end = if p + 1 == pieces {
                                    v_end
                                } else {
                                    (off + piece_sz).min(v_end)
                                };
                                if p_end > off {
                                    push_unassigned(&mut inner.unassigned, (off, p_end));
                                }
                                off = p_end;
                            }
                            self.done_cv.notify_all();
                            self.activate_slot(
                                slot_id,
                                split_point,
                                my_end,
                                false,
                                usize::MAX,
                                now_ms,
                            );
                            return Some(ChunkLease {
                                start: split_point,
                                end: my_end,
                                is_hedge: false,
                                hedge_target: usize::MAX,
                            });
                        }

                        self.activate_slot(slot_id, split_point, v_end, false, usize::MAX, now_ms);
                        return Some(ChunkLease {
                            start: split_point,
                            end: v_end,
                            is_hedge: false,
                            hedge_target: usize::MAX,
                        });
                    }
                }
            }
        }

        // 3. Hedged Tail Racing: if a slow/stalled flow is holding up final completion,
        // race its remaining tail with up to 2 idle fast workers!
        if active_hedges < 2 {
            if let Some((victim_idx, v_cur, v_end, _)) = best_hedge_candidate {
                self.hedges_count.fetch_add(1, Ordering::Relaxed);
                self.activate_slot(slot_id, v_cur, v_end, true, victim_idx, now_ms);
                return Some(ChunkLease {
                    start: v_cur,
                    end: v_end,
                    is_hedge: true,
                    hedge_target: victim_idx,
                });
            }
        }

        None
    }

    fn activate_slot(
        &self,
        slot_id: usize,
        start: u64,
        end: u64,
        is_hedge: bool,
        hedge_target: usize,
        now_ms: u64,
    ) {
        let slot = &self.slots[slot_id];
        slot.start.store(start, Ordering::Relaxed);
        slot.cursor.store(start, Ordering::Relaxed);
        slot.end.store(end, Ordering::Relaxed);
        slot.is_hedge.store(is_hedge, Ordering::Relaxed);
        slot.hedge_target.store(hedge_target, Ordering::Relaxed);
        slot.last_progress_ms.store(now_ms, Ordering::Relaxed);
        slot.active.store(true, Ordering::Release);
    }

    pub fn has_any_active_work(&self) -> bool {
        if self.done.load(Ordering::Acquire) {
            return false;
        }
        let inner = self.inner.lock().unwrap();
        if !inner.unassigned.is_empty() {
            return true;
        }
        drop(inner);
        self.slots.iter().any(|s| s.active.load(Ordering::Acquire))
    }

    pub fn is_complete(&self) -> bool {
        self.inner.lock().unwrap().completed.is_complete(self.file_size)
    }

    /// True live byte progress summed from cache-line-isolated per-worker counters.
    pub fn live_progress_bytes(&self) -> u64 {
        let sum: u64 = self
            .slots
            .iter()
            .map(|s| s.bytes_done.load(Ordering::Relaxed))
            .sum();
        sum.min(self.file_size)
    }
}

fn push_unassigned(queue: &mut Vec<(u64, u64)>, range: (u64, u64)) {
    if range.0 >= range.1 {
        return;
    }
    queue.push(range);
    queue.sort_unstable_by_key(|&(s, _)| s);
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(queue.len());
    for (s, e) in queue.drain(..) {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    *queue = merged;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn work_stealing_and_contiguous_extension_complete_exact() {
        let size = 64 * 1024 * 1024; // 64 MiB
        let sched = WorkScheduler::new(size, 4, 2 * 1024 * 1024, 512 * 1024, 10.0);

        let l0 = sched.acquire_work(0).unwrap();
        assert_eq!(l0.start, 0);
        // Simulate worker 0 finishing chunk 0 and extending into chunk 1 without aborting
        let ext = sched.try_extend_contiguous(0, l0.end);
        assert!(ext.is_some());
        let new_end = ext.unwrap();
        sched.slots[0].cursor.store(new_end, Ordering::Release);
        sched.release_slot(0, new_end);

        // Worker 1 grabs chunk 2 and stalls at halfway
        let l1 = sched.acquire_work(1).unwrap();
        let mid = l1.start + (l1.end - l1.start) / 4;
        sched.slots[1].cursor.store(mid, Ordering::Release);
        sched.slots[1].rate_bps.store(1_000_000, Ordering::Relaxed);

        // Worker 2 grabs chunk 3 and finishes it
        let l2 = sched.acquire_work(2).unwrap();
        sched.slots[2].cursor.store(l2.end, Ordering::Release);
        sched.slots[2].rate_bps.store(50_000_000, Ordering::Relaxed);
        sched.release_slot(2, l2.end);

        // Worker 2 now steals from slow Worker 1!
        let stolen = sched.acquire_work(2).unwrap();
        assert!(!stolen.is_hedge);
        assert_eq!(stolen.end, l1.end);
        assert!(stolen.start > mid);
        assert_eq!(sched.slots[1].end.load(Ordering::Acquire), stolen.start);

        // Finish both
        sched.slots[1].cursor.store(stolen.start, Ordering::Release);
        sched.release_slot(1, stolen.start);
        sched.slots[2].cursor.store(stolen.end, Ordering::Release);
        sched.release_slot(2, stolen.end);

        assert!(sched.is_complete());
        assert_eq!(sched.steals_count.load(Ordering::Relaxed), 1);
        assert_eq!(sched.extensions_count.load(Ordering::Relaxed), 1);
    }
}
