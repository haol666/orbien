//! Minimal version comparison for self-upgrade decisions.
//!
//! Versions look like `3.11.0-fork.1`. Comparison is numeric on the dotted
//! core and treats anything after `-` (prerelease/build tag) as a tiebreaker:
//! a plain version is *newer* than the same core with a suffix, and suffixes
//! compare lexicographically segment by segment.

use std::cmp::Ordering;

fn core_parts(v: &str) -> (Vec<u64>, Vec<&str>) {
    let v = v.trim().trim_start_matches('v');
    let (core, suffix) = match v.split_once('-') {
        Some((c, s)) => (c, s),
        None => (v, ""),
    };
    let nums = core
        .split('.')
        .map(|p| p.parse::<u64>().unwrap_or(0))
        .collect();
    let suffix: Vec<&str> = if suffix.is_empty() {
        Vec::new()
    } else {
        suffix.split('.').collect()
    };
    (nums, suffix)
}

/// Compare two version strings. Returns `Ordering::Greater` when `a` is newer.
pub fn compare(a: &str, b: &str) -> Ordering {
    let (an, asuf) = core_parts(a);
    let (bn, bsuf) = core_parts(b);
    let len = an.len().max(bn.len());
    for i in 0..len {
        let x = an.get(i).copied().unwrap_or(0);
        let y = bn.get(i).copied().unwrap_or(0);
        match x.cmp(&y) {
            Ordering::Equal => {}
            other => return other,
        }
    }
    match (asuf.is_empty(), bsuf.is_empty()) {
        (true, true) => Ordering::Equal,
        // A release (no suffix) outranks its own prerelease.
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) => {
            let len = asuf.len().max(bsuf.len());
            for i in 0..len {
                let x = asuf.get(i).copied().unwrap_or("");
                let y = bsuf.get(i).copied().unwrap_or("");
                // Numeric segments compare numerically, others lexically.
                match (x.parse::<u64>(), y.parse::<u64>()) {
                    (Ok(nx), Ok(ny)) => match nx.cmp(&ny) {
                        Ordering::Equal => {}
                        other => return other,
                    },
                    _ => match x.cmp(y) {
                        Ordering::Equal => {}
                        other => return other,
                    },
                }
            }
            Ordering::Equal
        }
    }
}

/// True when `candidate` is strictly newer than `current`.
pub fn is_newer(candidate: &str, current: &str) -> bool {
    compare(candidate, current) == Ordering::Greater
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_core() {
        assert!(is_newer("3.11.0", "3.10.9"));
        assert!(!is_newer("3.10.0", "3.10.0"));
        assert!(is_newer("v3.11.0-fork.1", "3.10.0"));
    }

    #[test]
    fn prerelease_ordering() {
        assert!(is_newer("3.11.0", "3.11.0-fork.1"));
        assert!(!is_newer("3.11.0-fork.1", "3.11.0"));
        assert!(is_newer("3.11.0-fork.2", "3.11.0-fork.1"));
        assert!(is_newer("3.11.0-fork.10", "3.11.0-fork.9"));
    }

    #[test]
    fn junk_is_tolerated() {
        assert!(!is_newer("", "3.10.0"));
        assert!(is_newer("3.11", "3.10.0"));
    }
}
