//! Notifications for connections a blocklist stopped.
//!
//! The service keeps one entry per program and address, counting repeats.
//! The tray asks for them every few seconds and says something when an entry
//! appears that it has not seen: a program reaching for a listed address is
//! the strongest sign of infection Phoswire has, and nobody reads logs.
//! Repeats of an entry already shown are not announced again.

use std::collections::HashMap;
use std::net::SocketAddr;

use phoswire::ipc::BlocklistHit;

/// What to tell the user after one look at the hits.
#[derive(Debug, PartialEq, Eq)]
pub enum Alert {
    /// The first look after the tray started found hits it cannot know
    /// were shown before: `attempts` in all, by `entries` program/address pairs.
    Summary { attempts: u64, entries: usize },
    /// New entries since the last look; `latest` is the most recent.
    New { count: usize, latest: BlocklistHit },
}

#[derive(Default)]
pub struct Tracker {
    /// Entry key -> when its first hit was, so an entry cleared and hit again
    /// counts as new.
    seen: HashMap<String, u64>,
    started: bool,
}

fn key(hit: &BlocklistHit) -> String {
    // The service keys entries by address without the port, which changes.
    let addr = hit.remote.parse::<SocketAddr>().map(|a| a.ip().to_string()).unwrap_or_else(|_| hit.remote.clone());
    format!("{}|{addr}", hit.path.to_lowercase())
}

impl Tracker {
    pub fn update(&mut self, hits: &[BlocklistHit]) -> Option<Alert> {
        let mut new: Vec<&BlocklistHit> =
            hits.iter().filter(|h| self.seen.get(&key(h)) != Some(&h.first)).collect();
        self.seen = hits.iter().map(|h| (key(h), h.first)).collect();
        if !std::mem::replace(&mut self.started, true) {
            return (!hits.is_empty())
                .then(|| Alert::Summary { attempts: hits.iter().map(|h| h.count).sum(), entries: hits.len() });
        }
        new.sort_by_key(|h| h.last);
        let latest = (*new.last()?).clone();
        Some(Alert::New { count: new.len(), latest })
    }
}

/// `C:\Windows\System32\PING.EXE` -> `PING.EXE`; services stay named.
pub fn program(path: &str) -> &str {
    match path {
        "?" => "An unidentified program",
        p => p.rsplit('\\').next().unwrap_or(p),
    }
}

fn address(remote: &str) -> String {
    remote.parse::<SocketAddr>().map(|a| a.ip().to_string()).unwrap_or_else(|_| remote.to_string())
}

fn lists(hit: &BlocklistHit) -> String {
    if hit.lists.is_empty() {
        "a blocklist".into()
    } else {
        hit.lists.join(", ")
    }
}

/// Title and text for the notification.
pub fn text(alert: &Alert) -> (String, String) {
    match alert {
        Alert::Summary { attempts, entries } => (
            "Phoswire blocked known-bad addresses".into(),
            format!(
                "{attempts} connection attempt{} by {entries} program/address pair{} since the service started. \
                 Click for details.",
                plural(*attempts as usize),
                plural(*entries)
            ),
        ),
        Alert::New { count: 1, latest } => (
            "Phoswire blocked a known-bad address".into(),
            format!(
                "{} tried to reach {}, which is on {}. It may be compromised. Click for details.",
                program(&latest.path),
                address(&latest.remote),
                lists(latest)
            ),
        ),
        Alert::New { count, latest } => (
            format!("Phoswire blocked {count} known-bad addresses"),
            format!(
                "Latest: {} tried to reach {} ({}). Click for details.",
                program(&latest.path),
                address(&latest.remote),
                lists(latest)
            ),
        ),
    }
}

fn plural(n: usize) -> &'static str {
    if n == 1 {
        ""
    } else {
        "s"
    }
}

fn age(then: u64, now: u64) -> String {
    let secs = now.saturating_sub(then);
    match secs {
        0..=59 => format!("{secs}s ago"),
        60..=3599 => format!("{}m ago", secs / 60),
        3600..=86_399 => format!("{}h ago", secs / 3600),
        _ => format!("{}d ago", secs / 86_400),
    }
}

/// Most entries listed in the details box.
const SHOWN: usize = 15;

/// The details box: the most recent entries first.
pub fn report(hits: &[BlocklistHit], now: u64) -> String {
    if hits.is_empty() {
        return "No connection has been stopped by a blocklist since the service started.".into();
    }
    let mut sorted: Vec<&BlocklistHit> = hits.iter().collect();
    sorted.sort_by_key(|h| std::cmp::Reverse(h.last));
    let mut out = String::from(
        "These programs tried to connect to addresses on a blocklist. The connections were stopped, but a program \
         that does this may be compromised: consider a malware scan.\n\n",
    );
    for h in sorted.iter().take(SHOWN) {
        out.push_str(&format!(
            "{}  \u{2192}  {}  \u{00d7}{}, last {}  [{}]\n    {}\n",
            program(&h.path),
            h.remote,
            h.count,
            age(h.last, now),
            lists(h),
            h.path
        ));
    }
    if sorted.len() > SHOWN {
        out.push_str(&format!("\n\u{2026}and {} more.", sorted.len() - SHOWN));
    }
    out.push_str("\n`phoswire blocklist hits` in an elevated terminal lists them all.");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(path: &str, remote: &str, first: u64, last: u64, count: u64) -> BlocklistHit {
        BlocklistHit {
            path: path.into(),
            remote: remote.into(),
            protocol: 6,
            lists: vec!["spamhaus_drop".into()],
            count,
            first,
            last,
        }
    }

    #[test]
    fn first_look_summarises_and_later_looks_announce_only_new_entries() {
        let mut t = Tracker::default();
        let a = hit(r"C:\Windows\System32\PING.EXE", "1.10.16.5:0", 100, 150, 3);
        assert_eq!(t.update(std::slice::from_ref(&a)), Some(Alert::Summary { attempts: 3, entries: 1 }));
        // Repeats of a known entry: nothing to say, even with a new port.
        let mut repeat = a.clone();
        repeat.count = 9;
        repeat.last = 200;
        repeat.remote = "1.10.16.5:443".into();
        assert_eq!(t.update(&[repeat.clone()]), None);
        // A new program/address pair.
        let b = hit(r"C:\Tools\evil.exe", "[2001:678:254::1]:443", 210, 210, 1);
        assert_eq!(t.update(&[repeat.clone(), b.clone()]), Some(Alert::New { count: 1, latest: b.clone() }));
        // Two at once: counted, the latest named.
        let c = hit(r"C:\Tools\evil.exe", "1.19.0.7:80", 220, 230, 1);
        let d = hit("?", "1.19.0.8:80", 221, 225, 1);
        assert_eq!(t.update(&[repeat.clone(), b.clone(), c.clone(), d.clone()]), Some(Alert::New { count: 2, latest: c }));
    }

    #[test]
    fn cleared_entries_count_as_new_when_hit_again() {
        let mut t = Tracker::default();
        let a = hit(r"C:\x\a.exe", "1.10.16.5:443", 100, 100, 1);
        assert_eq!(t.update(&[]), None, "nothing to summarise at the start");
        assert!(matches!(t.update(std::slice::from_ref(&a)), Some(Alert::New { count: 1, .. })));
        assert_eq!(t.update(&[]), None, "`blocklist hits --clear`");
        let again = hit(r"C:\x\a.exe", "1.10.16.5:443", 500, 500, 1);
        assert!(matches!(t.update(&[again]), Some(Alert::New { count: 1, .. })));
    }

    #[test]
    fn texts_fit_the_notification() {
        let long = format!(r"C:\{}\{}.exe", "d".repeat(200), "p".repeat(100));
        let mut h = hit(&long, "[2001:678:254:1234:5678:9abc:def0:1]:443", 1, 2, 1);
        h.lists = vec!["spamhaus_drop".into(), "some_other_long_list_name".into()];
        let (title, body) = text(&Alert::New { count: 1, latest: h.clone() });
        assert!(title.encode_utf16().count() < 64);
        // Over-long text is cut by `copy_text`, never refused; just check the
        // usual case reads well.
        let (_, usual) = text(&Alert::New { count: 1, latest: hit(r"C:\Windows\System32\PING.EXE", "1.10.16.5:0", 1, 2, 1) });
        assert_eq!(usual, "PING.EXE tried to reach 1.10.16.5, which is on spamhaus_drop. It may be compromised. Click for details.");
        assert!(usual.encode_utf16().count() < 256);
        assert!(body.contains("p.exe tried to reach 2001:678:254:1234:5678:9abc:def0:1"));
        let (t, _) = text(&Alert::Summary { attempts: 1, entries: 1 });
        assert!(t.encode_utf16().count() < 64);
        assert_eq!(program("?"), "An unidentified program");
        assert_eq!(program(r"C:\Windows\System32\svchost.exe [service: Dnscache]"), "svchost.exe [service: Dnscache]");
    }

    #[test]
    fn the_report_lists_the_latest_first_and_stops_at_a_screenful() {
        assert!(report(&[], 0).starts_with("No connection"));
        let hits: Vec<_> = (0..20).map(|i| hit(&format!(r"C:\x\p{i}.exe"), "1.10.16.5:443", i, 1000 + i, 1)).collect();
        let r = report(&hits, 2000);
        assert!(r.find("p19.exe").unwrap() < r.find("p18.exe").unwrap());
        assert!(!r.contains("p4.exe "));
        assert!(r.contains("and 5 more"));
    }
}
