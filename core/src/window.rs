//! Time-window parsing and evaluation, in the server's local timezone.
//!
//! Syntax (one string per entry, entries are OR-combined):
//!
//! ```text
//! "always" | "*" | "24x7"        — every day, all day
//! "08:00-20:00"                  — every day, 08:00–20:00
//! "Mon-Fri 09:00-18:00"          — weekdays only
//! "Mon,Tue,Sat 09:00-12:00"      — specific days
//! "22:00-02:00"                  — overnight window (wraps midnight)
//! "weekdays 08:30-18:00"         — Mon-Fri alias
//! "weekend 10:00-16:00"          — Sat+Sun alias
//! "daily" / "all"                — every day, all day
//! ```
//!
//! An empty window set never matches: "not open" is the default-deny state.

use anyhow::{bail, Result};
use chrono::{DateTime, Datelike, Local, Timelike};

const DAY_NAMES: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const ALL_DAYS: u8 = 0b0111_1111;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowSet {
    spans: Vec<Span>,
    specs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Span {
    days: u8,       // bit 0 = Mon .. bit 6 = Sun
    start_min: u32, // minutes since midnight, inclusive
    end_min: u32,   // exclusive; start > end means overnight wrap
}

impl WindowSet {
    pub fn from_list(specs: &[String]) -> Result<Self> {
        let mut spans = Vec::with_capacity(specs.len());
        let mut kept = Vec::with_capacity(specs.len());
        for spec in specs {
            let spec = spec.trim();
            if spec.is_empty() {
                continue;
            }
            spans.push(parse_span(spec)?);
            kept.push(spec.to_string());
        }
        Ok(WindowSet { spans, specs: kept })
    }

    /// Original spec strings, for serialization to clients.
    pub fn specs(&self) -> &[String] {
        &self.specs
    }

    /// An empty set never matches (default deny).
    pub fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    pub fn contains(&self, now: &DateTime<Local>) -> bool {
        self.spans.iter().any(|span| span.contains(now))
    }
}

impl Span {
    fn contains(&self, now: &DateTime<Local>) -> bool {
        let day_idx = now.weekday().num_days_from_monday() as u32;
        let day_bit = 1u8 << day_idx;
        let minutes = now.hour() * 60 + now.minute();
        if self.start_min <= self.end_min {
            self.days & day_bit != 0 && minutes >= self.start_min && minutes < self.end_min
        } else {
            // Overnight window: the tail [00:00, end) applies to the NEXT day.
            let prev_bit = 1u8 << ((day_idx + 6) % 7);
            (self.days & day_bit != 0 && minutes >= self.start_min)
                || (self.days & prev_bit != 0 && minutes < self.end_min)
        }
    }
}

fn parse_span(spec: &str) -> Result<Span> {
    let lower = spec.to_ascii_lowercase();
    if matches!(lower.as_str(), "*" | "always" | "24x7" | "daily" | "all") {
        return Ok(Span {
            days: ALL_DAYS,
            start_min: 0,
            end_min: 24 * 60,
        });
    }

    let (days_part, time_part) = match spec.split_once(' ') {
        Some((d, t)) => (Some(d), t),
        None => (None, spec),
    };
    let days = match days_part {
        None => ALL_DAYS,
        Some(d) => parse_days(d)?,
    };
    let (start_min, end_min) = parse_time_range(time_part)?;
    if start_min == end_min {
        bail!("window '{spec}': start and end are the same");
    }
    Ok(Span {
        days,
        start_min,
        end_min,
    })
}

fn parse_days(spec: &str) -> Result<u8> {
    let lower = spec.to_ascii_lowercase();
    let days = match lower.as_str() {
        "weekdays" => 0b0001_1111,
        "weekend" | "weekends" => 0b0110_0000,
        "daily" | "all" | "*" => ALL_DAYS,
        _ => {
            let mut bits = 0u8;
            for part in spec.split(',') {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                bits |= parse_day_range(part)?;
            }
            bits
        }
    };
    if days == 0 {
        bail!("day spec '{spec}' matches no day");
    }
    Ok(days)
}

fn parse_day_range(part: &str) -> Result<u8> {
    if let Some((a, b)) = part.split_once('-') {
        let from = day_index(a.trim())?;
        let to = day_index(b.trim())?;
        let (lo, hi) = if from <= to {
            (from, to)
        } else {
            bail!("day range '{part}': start after end");
        };
        let mut bits = 0u8;
        for i in lo..=hi {
            bits |= 1 << i;
        }
        Ok(bits)
    } else {
        let idx = day_index(part)?;
        Ok(1 << idx)
    }
}

fn day_index(name: &str) -> Result<u32> {
    let lower = name.to_ascii_lowercase();
    let full = [
        "monday",
        "tuesday",
        "wednesday",
        "thursday",
        "friday",
        "saturday",
        "sunday",
    ];
    if let Some(pos) = full.iter().position(|d| *d == lower) {
        return Ok(pos as u32);
    }
    DAY_NAMES
        .iter()
        .position(|d| d.eq_ignore_ascii_case(name))
        .map(|p| p as u32)
        .ok_or_else(|| anyhow::anyhow!("unknown day '{name}' (expect Mon..Sun)"))
}

fn parse_time_range(spec: &str) -> Result<(u32, u32)> {
    let (a, b) = spec
        .split_once('-')
        .ok_or_else(|| anyhow::anyhow!("time range '{spec}' must look like HH:MM-HH:MM"))?;
    let start = parse_hhmm(a.trim(), false)?;
    let end = parse_hhmm(b.trim(), true)?;
    Ok((start, end))
}

fn parse_hhmm(s: &str, allow_2400: bool) -> Result<u32> {
    let (h, m) = s
        .split_once(':')
        .ok_or_else(|| anyhow::anyhow!("time '{s}' must look like HH:MM"))?;
    let hour: u32 = h
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("bad hour in '{s}'"))?;
    let minute: u32 = m
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("bad minute in '{s}'"))?;
    if hour == 24 && minute == 0 && allow_2400 {
        return Ok(24 * 60);
    }
    if hour > 23 || minute > 59 {
        bail!("time '{s}' out of range");
    }
    Ok(hour * 60 + minute)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn at(day: &str, h: u32, m: u32) -> DateTime<Local> {
        let idx = day_index(day).unwrap();
        // 2026-12-07 is a Monday; day 0 offset
        let date = chrono::NaiveDate::from_ymd_opt(2026, 12, 7).unwrap()
            + chrono::Duration::days(idx as i64);
        let time = chrono::NaiveTime::from_hms_opt(h, m, 0).unwrap();
        Local
            .from_local_datetime(&date.and_time(time))
            .single()
            .unwrap()
    }

    #[test]
    fn parse_daily_range() {
        let w = WindowSet::from_list(&["08:00-20:00".into()]).unwrap();
        assert!(w.contains(&at("Mon", 8, 0)));
        assert!(w.contains(&at("Sun", 19, 59)));
        assert!(!w.contains(&at("Mon", 20, 0)));
        assert!(!w.contains(&at("Mon", 7, 59)));
    }

    #[test]
    fn parse_weekday_spec() {
        let w = WindowSet::from_list(&["Mon-Fri 09:00-18:00".into()]).unwrap();
        assert!(w.contains(&at("Wed", 12, 0)));
        assert!(!w.contains(&at("Sat", 12, 0)));
    }

    #[test]
    fn overnight_wrap() {
        let w = WindowSet::from_list(&["Mon 22:00-02:00".into()]).unwrap();
        assert!(w.contains(&at("Mon", 23, 0)));
        assert!(w.contains(&at("Tue", 1, 0))); // tail belongs to Tuesday
        assert!(!w.contains(&at("Mon", 1, 0))); // Monday early is NOT the tail
        assert!(!w.contains(&at("Tue", 23, 0)));
    }

    #[test]
    fn always_and_empty() {
        let w = WindowSet::from_list(&["always".into()]).unwrap();
        assert!(w.contains(&at("Sun", 0, 0)));
        let empty = WindowSet::from_list(&[]).unwrap();
        assert!(empty.is_empty());
        assert!(!empty.contains(&at("Mon", 12, 0)));
    }

    #[test]
    fn union_of_entries() {
        let w =
            WindowSet::from_list(&["Mon 09:00-12:00".into(), "Sat 14:00-16:00".into()]).unwrap();
        assert!(w.contains(&at("Mon", 10, 0)));
        assert!(w.contains(&at("Sat", 15, 0)));
        assert!(!w.contains(&at("Mon", 15, 0)));
    }

    #[test]
    fn rejects_bad_specs() {
        assert!(WindowSet::from_list(&["9:00".into()]).is_err());
        assert!(WindowSet::from_list(&["Mon-Sun 25:00-26:00".into()]).is_err());
        assert!(WindowSet::from_list(&["Funday 08:00-09:00".into()]).is_err());
    }
}
