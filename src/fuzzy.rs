/// Fast, zero-dependency fzf-style fuzzy matcher for remote filenames and paths.
/// Supports:
/// - Multi-token space-separated queries (all tokens must match, any order)
/// - Case-insensitive subsequence matching with word-boundary, consecutive-run,
///   exact-substring, and prefix bonuses
/// - Typo-tolerant Damerau-Levenshtein fallback when strict subsequence finds no match

#[derive(Debug, Clone)]
pub struct FuzzyMatch<'a, T> {
    pub item: &'a T,
    pub text: &'a str,
    pub score: i32,
}

/// Score a single candidate string against a query. Returns `Some(score)` if matched.
pub fn fuzzy_score(query: &str, candidate: &str) -> Option<i32> {
    let q_trimmed = query.trim();
    if q_trimmed.is_empty() {
        return Some(0);
    }

    let tokens: Vec<&str> = q_trimmed.split_whitespace().collect();
    if tokens.len() > 1 {
        let mut total = 0i32;
        for tok in tokens {
            total += score_single_token(tok, candidate)?;
        }
        // Slight penalty for extra length so concise matches win ties
        total -= (candidate.len().min(200) as i32) / 4;
        return Some(total);
    }

    score_single_token(q_trimmed, candidate)
}

fn score_single_token(token: &str, candidate: &str) -> Option<i32> {
    let q: Vec<char> = token.chars().map(|c| c.to_ascii_lowercase()).collect();
    let orig: Vec<char> = candidate.chars().collect();
    let c: Vec<char> = orig.iter().map(|ch| ch.to_ascii_lowercase()).collect();

    if q.is_empty() {
        return Some(0);
    }
    if q.len() > c.len() {
        // Still allow typo fallback for short single-char insertions
        return typo_fallback_score(&q, &c);
    }

    // Fast exact / basename exact bonuses
    let base_start = candidate.rfind('/').map(|i| i + 1).unwrap_or(0);
    let base_lower: String = candidate[base_start..].to_ascii_lowercase();
    let q_str: String = q.iter().collect();

    let mut bonus = 0i32;
    if base_lower == q_str || candidate.eq_ignore_ascii_case(token) {
        bonus += 10_000;
    } else if base_lower.starts_with(&q_str) {
        bonus += 2_000;
    } else if base_lower.contains(&q_str) {
        bonus += 900;
    } else if candidate.to_ascii_lowercase().contains(&q_str) {
        bonus += 600;
    }

    // Prefer best subsequence alignment (especially starting inside basename when possible)
    let best_sub = best_subsequence_score(&q, &orig, &c, base_start);
    if let Some(sub_score) = best_sub {
        let len_penalty = (c.len().saturating_sub(q.len())).min(120) as i32;
        return Some(bonus + sub_score - len_penalty);
    }

    // Typo-tolerant fallback (handles single/double typos & transpositions like "deiban" -> "debian")
    typo_fallback_score(&q, &c)
}

fn best_subsequence_score(
    q: &[char],
    orig: &[char],
    lower: &[char],
    base_start: usize,
) -> Option<i32> {
    // Try greedy best alignment from every occurrence of q[0] (bounded for speed)
    let mut best: Option<i32> = None;
    let mut starts_checked = 0usize;

    for start_idx in 0..lower.len() {
        if lower[start_idx] != q[0] {
            continue;
        }
        starts_checked += 1;
        if starts_checked > 32 {
            break;
        }

        let mut qi = 0usize;
        let mut score = 0i32;
        let mut prev_match: Option<usize> = None;
        let mut consecutive = 0i32;

        for ci in start_idx..lower.len() {
            if lower[ci] == q[qi] {
                score += 16;
                if ci >= base_start {
                    score += 8; // prefer matches in filename over parent path
                }
                if is_boundary(orig, ci) {
                    score += 36;
                }
                if let Some(pm) = prev_match {
                    if ci == pm + 1 {
                        consecutive += 1;
                        score += 24 + consecutive.min(6) * 6;
                    } else {
                        consecutive = 0;
                        let gap = (ci - pm - 1) as i32;
                        score -= gap.min(12) * 2;
                    }
                }
                prev_match = Some(ci);
                qi += 1;
                if qi == q.len() {
                    break;
                }
            }
        }

        if qi == q.len() {
            if best.map_or(true, |b| score > b) {
                best = Some(score);
            }
        }
    }
    best
}

#[inline]
fn is_boundary(orig: &[char], idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let prev = orig[idx - 1];
    let cur = orig[idx];
    matches!(prev, '/' | '-' | '_' | '.' | ' ')
        || (prev.is_ascii_lowercase() && cur.is_ascii_uppercase())
        || (prev.is_ascii_alphabetic() && cur.is_ascii_digit())
        || (prev.is_ascii_digit() && cur.is_ascii_alphabetic())
}

fn typo_fallback_score(q: &[char], candidate: &[char]) -> Option<i32> {
    if q.len() < 3 {
        return None;
    }
    // Check edit distance against the full candidate and each delimiter-separated segment
    let mut best_sim = 0.0f64;

    let check_slice = |s: &[char], best: &mut f64| {
        if s.is_empty() {
            return;
        }
        // Only compare similarly sized windows to avoid false positives
        let max_len = q.len().max(s.len());
        if max_len > q.len() * 2 + 4 {
            return;
        }
        let dist = damerau_levenshtein(q, s);
        let max_allowed = (q.len() / 3).max(1).min(3);
        if dist <= max_allowed {
            let sim = 1.0 - (dist as f64 / max_len as f64);
            if sim > *best {
                *best = sim;
            }
        }
    };

    check_slice(candidate, &mut best_sim);

    // Split candidate on separators (/, -, _, .) and also check sliding windows of adjacent segments
    let mut segs: Vec<(usize, usize)> = Vec::new();
    let mut start = 0usize;
    for (i, &ch) in candidate.iter().enumerate() {
        if matches!(ch, '/' | '-' | '_' | '.' | ' ') {
            if i > start {
                segs.push((start, i));
            }
            start = i + 1;
        }
    }
    if start < candidate.len() {
        segs.push((start, candidate.len()));
    }
    for i in 0..segs.len() {
        check_slice(&candidate[segs[i].0..segs[i].1], &mut best_sim);
        if i + 1 < segs.len() {
            check_slice(&candidate[segs[i].0..segs[i + 1].1], &mut best_sim);
        }
    }

    if best_sim >= 0.62 {
        Some((best_sim * 250.0) as i32)
    } else {
        None
    }
}

fn damerau_levenshtein(a: &[char], b: &[char]) -> usize {
    let n = a.len();
    let m = b.len();
    let mut d = vec![vec![0usize; m + 1]; n + 1];
    for i in 0..=n {
        d[i][0] = i;
    }
    for j in 0..=m {
        d[0][j] = j;
    }
    for i in 1..=n {
        for j in 1..=m {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut val = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                val = val.min(d[i - 2][j - 2] + 1);
            }
            d[i][j] = val;
        }
    }
    d[n][m]
}

/// Rank a slice of items by fuzzy match score (descending).
pub fn rank_matches<'a, T, F>(
    query: &str,
    items: &'a [T],
    key_fn: F,
) -> Vec<FuzzyMatch<'a, T>>
where
    F: Fn(&'a T) -> &'a str,
{
    let mut out: Vec<FuzzyMatch<'a, T>> = items
        .iter()
        .filter_map(|item| {
            let text = key_fn(item);
            fuzzy_score(query, text).map(|score| FuzzyMatch { item, text, score })
        })
        .collect();
    out.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.text.len().cmp(&b.text.len())));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranks_real_world_filenames_accurately() {
        let files = vec![
            "debian-13.8.0-amd64-netinst.iso",
            "debian-edu-13.8.0-amd64-netinst.iso",
            "debian-mac-13.8.0-amd64-netinst.iso",
            "SHA256SUMS",
            "SHA512SUMS.sign",
        ];

        let m1 = rank_matches("deb13netinst", &files, |s| s);
        assert_eq!(m1[0].text, "debian-13.8.0-amd64-netinst.iso");

        let m2 = rank_matches("mac netinst", &files, |s| s);
        assert_eq!(m2[0].text, "debian-mac-13.8.0-amd64-netinst.iso");

        // Typo tolerance: "deiban" -> matches debian ISOs
        let m3 = rank_matches("deiban", &files, |s| s);
        assert!(!m3.is_empty());
        assert!(m3[0].text.starts_with("debian"));

        // Shorter exact match beats .sig
        let gcc = vec!["gcc-9.5.0.tar.xz.sig", "gcc-9.5.0.tar.xz", "gcc-9.5.0.tar.gz"];
        let m4 = rank_matches("gcc95xz", &gcc, |s| s);
        assert_eq!(m4[0].text, "gcc-9.5.0.tar.xz");
    }
}
