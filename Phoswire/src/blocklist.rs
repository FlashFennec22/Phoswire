//! IP blocklists: known-bad addresses that no program may connect to, not
//! even a whitelisted one.
//!
//! Lists are imported from files in the FireHOL `.netset`/`.ipset` format
//! (one address or CIDR per line, `#` comments), which also covers Spamhaus
//! DROP and abuse.ch's plain-text lists. On import every list is cleaned:
//! entries that touch private, loopback, link-local, multicast or other
//! reserved space are dropped, because many published lists (FireHOL
//! level 1 among them) include those ranges as "bogons", and blocking them
//! outbound would cut the machine off from its own network.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use crate::config::Config;

/// Most entries all lists together may hold once merged; each one becomes a
/// filter in the Windows filter engine.
pub const MAX_ENTRIES: usize = 50_000;
/// Largest list file read.
pub const MAX_FILE: u64 = 16 * 1024 * 1024;
/// Broader entries are refused: a list with a /4 in it is a mistake.
const MIN_PREFIX_V4: u8 = 8;
const MIN_PREFIX_V6: u8 = 16;

/// An IPv4 or IPv6 network with its host bits cleared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Net {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl fmt::Display for Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let full = if self.addr.is_ipv4() { 32 } else { 128 };
        if self.prefix == full {
            write!(f, "{}", self.addr)
        } else {
            write!(f, "{}/{}", self.addr, self.prefix)
        }
    }
}

impl Net {
    fn bits(addr: IpAddr) -> u8 {
        if addr.is_ipv4() {
            32
        } else {
            128
        }
    }

    /// The network `addr/prefix`, host bits cleared; `None` if the prefix is
    /// too long for the address family.
    pub fn new(addr: IpAddr, prefix: u8) -> Option<Net> {
        let bits = Self::bits(addr);
        if prefix > bits {
            return None;
        }
        let (value, _) = to_u128(addr);
        Some(Net { addr: from_u128(value & mask(prefix, bits), addr.is_ipv4()), prefix })
    }

    /// Parses `1.2.3.4`, `1.2.3.0/24`, `2001:db8::/32` and the like.
    pub fn parse(s: &str) -> Option<Net> {
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = addr.parse().ok()?;
        let prefix = match prefix {
            Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.len() <= 3 => p.parse().ok()?,
            Some(_) => return None,
            None => Self::bits(addr),
        };
        Net::new(addr, prefix)
    }

    pub fn contains(&self, addr: IpAddr) -> bool {
        if addr.is_ipv4() != self.addr.is_ipv4() {
            return false;
        }
        let bits = Self::bits(addr);
        let m = mask(self.prefix, bits);
        to_u128(addr).0 & m == to_u128(self.addr).0
    }

    /// True when the two networks share at least one address, which for
    /// prefixes means one contains the other.
    pub fn overlaps(&self, other: &Net) -> bool {
        if self.addr.is_ipv4() != other.addr.is_ipv4() {
            return false;
        }
        let shorter = if self.prefix <= other.prefix { self } else { other };
        let longer = if shorter == self { other } else { self };
        shorter.contains(longer.addr)
    }

    /// True when every address in `other` is in this network.
    pub fn covers(&self, other: &Net) -> bool {
        self.prefix <= other.prefix && self.contains(other.addr)
    }
}

fn mask(prefix: u8, bits: u8) -> u128 {
    let all = if bits == 32 { u32::MAX as u128 } else { u128::MAX };
    match bits - prefix {
        _ if prefix == 0 => 0,
        0 => all,
        host => all & !((1u128 << host) - 1),
    }
}

fn to_u128(addr: IpAddr) -> (u128, u8) {
    match addr {
        IpAddr::V4(a) => (u32::from(a) as u128, 32),
        IpAddr::V6(a) => (u128::from(a), 128),
    }
}

fn from_u128(v: u128, v4: bool) -> IpAddr {
    if v4 {
        IpAddr::V4(Ipv4Addr::from(v as u32))
    } else {
        IpAddr::V6(Ipv6Addr::from(v))
    }
}

/// Address space that must never be blocked outbound, or that no public
/// list has any business covering.
fn reserved() -> Vec<Net> {
    [
        "0.0.0.0/8",       // "this network"
        "10.0.0.0/8",      // private
        "100.64.0.0/10",   // carrier-grade NAT
        "127.0.0.0/8",     // loopback
        "169.254.0.0/16",  // link-local
        "172.16.0.0/12",   // private
        "192.0.0.0/24",    // IETF protocol assignments
        "192.168.0.0/16",  // private
        "198.18.0.0/15",   // benchmarking
        "224.0.0.0/3",     // multicast and reserved, through broadcast
        "2001:db8::/32",   // documentation
        "2002::/16",       // 6to4: embeds IPv4, private ranges included
    ]
    .iter()
    .map(|s| Net::parse(s).unwrap())
    .collect()
}

/// Global unicast IPv6. Anything outside it (loopback, link-local, ULA,
/// multicast, IPv4-mapped) is dropped.
fn global_v6() -> Net {
    Net::parse("2000::/3").unwrap()
}

/// What importing a list kept and dropped.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Parsed {
    /// Clean and merged, sorted.
    pub nets: Vec<Net>,
    /// Lines that were neither blank, a comment nor an address.
    pub invalid: usize,
    /// Entries that touched private or reserved space.
    pub reserved: usize,
    /// Entries broader than /8 (IPv4) or /16 (IPv6).
    pub too_broad: usize,
}

/// Reads a list. `#` and `;` start comments; only the first word of a line
/// counts, so `1.2.3.0/24 ; SBL123` works.
pub fn parse(text: &str) -> Parsed {
    let reserved = reserved();
    let global_v6 = global_v6();
    let mut out = Parsed::default();
    let mut nets = Vec::new();
    for line in text.lines() {
        let line = line.split(['#', ';']).next().unwrap_or("").trim();
        let Some(word) = line.split_whitespace().next() else { continue };
        let Some(net) = Net::parse(word) else {
            out.invalid += 1;
            continue;
        };
        let min = if net.addr.is_ipv4() { MIN_PREFIX_V4 } else { MIN_PREFIX_V6 };
        if (net.addr.is_ipv6() && !global_v6.covers(&net)) || reserved.iter().any(|r| r.overlaps(&net)) {
            out.reserved += 1;
        } else if net.prefix < min {
            out.too_broad += 1;
        } else {
            nets.push(net);
        }
    }
    out.nets = aggregate(nets);
    out
}

/// Sorts, removes entries covered by others, and merges neighbours into
/// their common network (`10.0.0.0/25` + `10.0.0.128/25` = `10.0.0.0/24`)
/// until nothing more can be merged.
pub fn aggregate(mut nets: Vec<Net>) -> Vec<Net> {
    // IPv4 sorts before IPv6; within a family by address, then broadest first.
    nets.sort();
    nets.dedup();
    let mut out: Vec<Net> = Vec::with_capacity(nets.len());
    for net in nets {
        if out.last().is_some_and(|last| last.covers(&net)) {
            continue;
        }
        let mut net = net;
        // Sorted and disjoint, so a mergeable neighbour can only be on top.
        while let Some(&last) = out.last() {
            match sibling_parent(&last, &net) {
                Some(parent) => {
                    out.pop();
                    net = parent;
                }
                None => break,
            }
        }
        out.push(net);
    }
    out
}

/// The network `a` and `b` are the two halves of, if they are.
fn sibling_parent(a: &Net, b: &Net) -> Option<Net> {
    if a.addr.is_ipv4() != b.addr.is_ipv4() || a.prefix != b.prefix || a.prefix == 0 {
        return None;
    }
    let bits = Net::bits(a.addr);
    let parent = Net::new(a.addr, a.prefix - 1)?;
    let (pa, _) = to_u128(parent.addr);
    let half = 1u128 << (bits - a.prefix);
    (to_u128(a.addr).0 == pa && to_u128(b.addr).0 == pa | half).then_some(parent)
}

// ---------------------------------------------------------------------------
// Downloaded lists
// ---------------------------------------------------------------------------

/// How long a downloaded list is kept before it is fetched again.
pub const REFRESH_SECS: u64 = 24 * 3600;
/// The shortest gap between two downloads of one URL, scheduled or asked
/// for. Spamhaus asks for at least an hour between automated downloads.
pub const MIN_INTERVAL_SECS: u64 = 3600;
/// Largest download accepted per URL.
pub const MAX_DOWNLOAD: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// One address or CIDR per line (FireHOL `.netset`/`.ipset` and similar).
    Netset,
    /// Spamhaus's line-per-record JSON, ending in a metadata record.
    SpamhausJson,
}

/// A list Phoswire knows where to download.
pub struct Preset {
    pub name: &'static str,
    pub title: &'static str,
    pub urls: &'static [&'static str],
    pub format: Format,
    /// Shown with the list, as the source asks.
    pub credit: &'static str,
}

pub const PRESETS: &[Preset] = &[Preset {
    name: "spamhaus_drop",
    title: "Spamhaus DROP (IPv4 and IPv6)",
    urls: &["https://www.spamhaus.org/drop/drop_v4.json", "https://www.spamhaus.org/drop/drop_v6.json"],
    format: Format::SpamhausJson,
    credit: "Data from the Spamhaus DROP list, courtesy of The Spamhaus Project (https://www.spamhaus.org/drop/); \
             terms: https://www.spamhaus.org/drop/terms/",
}];

pub fn preset(name: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|p| p.name == name)
}

/// The networks in a Spamhaus DROP JSON file, as netset text, and the
/// file's copyright and date, which Spamhaus asks to keep with the data.
///
/// The file is refused unless it ends in its metadata record and holds as
/// many records as that says, so a cut-off download is never taken for a
/// shorter list.
pub fn spamhaus_json(body: &str) -> Result<(String, String), String> {
    let mut text = String::new();
    let mut records = 0u64;
    let mut meta = None;
    for (i, line) in body.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let record: serde_json::Value =
            serde_json::from_str(line).map_err(|e| format!("line {} is not a JSON record ({e})", i + 1))?;
        match record.get("type").and_then(|t| t.as_str()) {
            Some("metadata") => {
                meta = Some(record);
                continue;
            }
            // Other kinds of record carry no network to block.
            Some(_) => {}
            None => {
                let cidr = record
                    .get("cidr")
                    .and_then(|c| c.as_str())
                    .ok_or_else(|| format!("line {} has no `cidr`", i + 1))?;
                text.push_str(cidr);
                text.push('\n');
            }
        }
        records += 1;
    }
    let meta = meta.ok_or("the file has no metadata record, so the download is incomplete")?;
    if let Some(expected) = meta.get("records").and_then(|r| r.as_u64()) {
        if expected != records {
            return Err(format!("the file says it holds {expected} records but has {records}; incomplete download"));
        }
    }
    let copyright = meta.get("copyright").and_then(|c| c.as_str()).unwrap_or("(c) The Spamhaus Project");
    let notice = match meta.get("timestamp").and_then(|t| t.as_u64()) {
        Some(t) => format!("{copyright}; list dated {} UTC", utc_date(t)),
        None => copyright.to_string(),
    };
    Ok((text, notice))
}

/// `YYYY-MM-DD HH:MM` for Unix seconds.
pub fn utc_date(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let (hour, minute) = ((secs % 86_400) / 3600, (secs % 3600) / 60);
    // Howard Hinnant's days-to-civil algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}")
}

/// Whether a download may replace a list of `old` entries with `new`. A
/// list that suddenly shrinks or balloons is more likely broken, or
/// tampered with, than real, so it is held back until confirmed with
/// `--force`.
pub fn check_update(old: usize, new: usize) -> Result<(), String> {
    if old >= 10 && new < old / 2 {
        return Err(format!("the new copy has {new} entries, less than half of the {old} in force"));
    }
    if old >= 100 && new > old * 3 {
        return Err(format!("the new copy has {new} entries, more than three times the {old} in force"));
    }
    Ok(())
}

/// When a downloaded list is next due: a day after the last successful
/// download, spread over the following hour so that installs do not all
/// ask at once, and never within an hour of the last attempt.
pub fn next_check(name: &str, updated: u64, checked: u64) -> u64 {
    // FNV-1a: a stable spread per list.
    let spread = name.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3));
    (updated + REFRESH_SECS + spread % MIN_INTERVAL_SECS).max(checked + MIN_INTERVAL_SECS)
}

/// True for a name that is safe to use as a file name and on the command
/// line: 1 to 64 letters, digits, `-` and `_`.
pub fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn dir() -> PathBuf {
    Config::dir().join("blocklists")
}

/// Where the cleaned copy of list `name` is kept.
pub fn file(name: &str) -> PathBuf {
    dir().join(format!("{name}.txt"))
}

/// The cleaned list as saved: a header and one network per line.
pub fn render(name: &str, source: &str, notice: Option<&str>, nets: &[Net]) -> String {
    let mut out = format!("# Phoswire blocklist `{name}`, cleaned from {source}\n");
    if let Some(notice) = notice {
        out.push_str(&format!("# {notice}\n"));
    }
    out.push_str(&format!("# {} entries\n", nets.len()));
    for net in nets {
        out.push_str(&net.to_string());
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Net {
        Net::parse(s).unwrap_or_else(|| panic!("{s}"))
    }

    fn strs(nets: &[Net]) -> Vec<String> {
        nets.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn networks_parse_and_lose_their_host_bits() {
        assert_eq!(n("1.2.3.4/24").to_string(), "1.2.3.0/24");
        assert_eq!(n("1.2.3.4").to_string(), "1.2.3.4");
        assert_eq!(n("1.2.3.4/32").to_string(), "1.2.3.4");
        assert_eq!(n("2001:db8:1::5/48").to_string(), "2001:db8:1::/48");
        assert_eq!(n("0.0.0.0/0").to_string(), "0.0.0.0/0");
        for bad in ["", "1.2.3", "1.2.3.4/33", "1.2.3.4/", "1.2.3.4/-1", "::/129", "1.2.3.4/2a", "host.example", "1.2.3.4/0024"] {
            assert_eq!(Net::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn containment_and_overlap() {
        assert!(n("10.0.0.0/8").contains("10.200.1.1".parse().unwrap()));
        assert!(!n("10.0.0.0/8").contains("11.0.0.1".parse().unwrap()));
        assert!(!n("10.0.0.0/8").contains("::a00:1".parse().unwrap()));
        assert!(n("224.0.0.0/3").overlaps(&n("239.1.2.0/24")));
        assert!(n("239.1.2.0/24").overlaps(&n("224.0.0.0/3")));
        assert!(n("0.0.0.0/0").overlaps(&n("192.168.1.1")));
        assert!(!n("8.8.8.0/24").overlaps(&n("8.8.9.0/24")));
        assert!(n("0.0.0.0/0").contains("255.255.255.255".parse().unwrap()));
    }

    #[test]
    fn reserved_space_is_never_kept() {
        let text = "\
# firehol_level1 style
0.0.0.0/8
0.0.0.0/0
10.0.0.0/8
100.64.0.0/10
127.0.0.0/8
169.254.0.0/16
172.16.0.0/12
192.168.0.0/16
192.168.1.0/24
224.0.0.0/3
255.255.255.255
128.0.0.0/2
::1
fe80::/10
fc00::/7
ff02::1
::ffff:1.2.3.4
2001:db8::/32
5.188.10.0/23
2a0b:4340::/32
";
        let parsed = parse(text);
        assert_eq!(strs(&parsed.nets), ["5.188.10.0/23", "2a0b:4340::/32"]);
        // 128.0.0.0/2 contains 169.254/16 and 172.16/12: dropped as reserved.
        assert_eq!(parsed.reserved, 18);
        assert_eq!(parsed.invalid, 0);
        assert_eq!(parsed.too_broad, 0);
    }

    #[test]
    fn over_broad_entries_are_refused() {
        // (1.0.0.0/7 would be 0.0.0.0/7, which is reserved, not too broad.)
        let parsed = parse("2.0.0.0/7\n2400::/12\n1.0.0.0/8\n");
        assert_eq!(strs(&parsed.nets), ["1.0.0.0/8"]);
        assert_eq!(parsed.too_broad, 2);
    }

    #[test]
    fn comments_and_annotations_are_ignored() {
        let text = "\
; Spamhaus DROP List
1.10.16.0/20 ; SBL256894
  1.19.0.0/16 # trailing
# only a comment

1.32.128.0/18\textra words
not-an-address
1.2.3.4/99
";
        let parsed = parse(text);
        assert_eq!(strs(&parsed.nets), ["1.10.16.0/20", "1.19.0.0/16", "1.32.128.0/18"]);
        assert_eq!(parsed.invalid, 2);
    }

    #[test]
    fn neighbours_merge_and_covered_entries_go() {
        let nets = ["8.8.8.0/25", "8.8.8.128/25", "8.8.9.0/24", "8.8.8.7", "9.9.9.9", "9.9.9.9/32", "9.9.9.8"]
            .map(n)
            .to_vec();
        assert_eq!(strs(&aggregate(nets)), ["8.8.8.0/23", "9.9.9.8/31"]);
        // Not siblings: same size, adjacent, but not halves of one network.
        assert_eq!(strs(&aggregate(vec![n("8.8.9.0/24"), n("8.8.10.0/24")])), ["8.8.9.0/24", "8.8.10.0/24"]);
        // Merging cascades.
        let quarters = ["20.0.0.0/26", "20.0.0.64/26", "20.0.0.128/26", "20.0.0.192/26"].map(n).to_vec();
        assert_eq!(strs(&aggregate(quarters)), ["20.0.0.0/24"]);
        let v6 = ["2a00::/33", "2a00:0:8000::/33", "2a00::1"].map(n).to_vec();
        assert_eq!(strs(&aggregate(v6)), ["2a00::/32"]);
    }

    #[test]
    fn aggregation_never_changes_what_is_covered() {
        // A small pseudo-random set, checked address by address.
        let mut seed = 0x1234_5678u32;
        let mut rand = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        let nets: Vec<Net> = (0..300)
            .map(|_| Net::new(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 | (rand() & 0x3ff))), 24 + (rand() % 9) as u8).unwrap())
            .collect();
        let merged = aggregate(nets.clone());
        assert!(merged.len() <= nets.len());
        for i in 0..0x400u32 {
            let a = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 | i));
            assert_eq!(nets.iter().any(|n| n.contains(a)), merged.iter().any(|n| n.contains(a)), "{a}");
        }
        // Disjoint and sorted.
        for w in merged.windows(2) {
            assert!(!w[0].overlaps(&w[1]) && w[0] < w[1], "{} {}", w[0], w[1]);
        }
    }

    #[test]
    fn saved_lists_read_back_the_same() {
        let parsed = parse("5.188.10.0/23\n2a0b:4340::/32\n1.2.3.4\n");
        let again = parse(&render("test", r"C:\lists\x.netset", Some("(c) someone; dated today"), &parsed.nets));
        assert_eq!(parsed, again);
    }

    const DROP_SAMPLE: &str = r#"{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}
{"cidr":"1.19.0.0/16","sblid":"SBL434604","rir":"apnic"}
{"cidr":"2001:678:254::/48","sblid":"SBL697648","rir":"ripencc"}
{"type":"metadata","timestamp":1797596804,"size":200,"records":3,"copyright":"(c) 2026 The Spamhaus Project SLU","terms":"https://www.spamhaus.org/drop/terms/"}
"#;

    #[test]
    fn spamhaus_json_is_read_with_its_notice() {
        let (text, notice) = spamhaus_json(DROP_SAMPLE).unwrap();
        assert_eq!(text, "1.10.16.0/20\n1.19.0.0/16\n2001:678:254::/48\n");
        assert_eq!(notice, "(c) 2026 The Spamhaus Project SLU; list dated 2026-12-18 12:26 UTC");
        assert_eq!(parse(&text).nets.len(), 3);
    }

    #[test]
    fn incomplete_spamhaus_downloads_are_refused() {
        // Cut off before the metadata record.
        let cut: String = DROP_SAMPLE.lines().take(2).map(|l| format!("{l}\n")).collect();
        assert!(spamhaus_json(&cut).unwrap_err().contains("incomplete"));
        // A record lost from the middle.
        let lost: String = DROP_SAMPLE.lines().enumerate().filter(|(i, _)| *i != 1).map(|(_, l)| format!("{l}\n")).collect();
        assert!(spamhaus_json(&lost).unwrap_err().contains("incomplete"));
        // Cut off mid-record.
        assert!(spamhaus_json(&DROP_SAMPLE[..DROP_SAMPLE.len() - 40]).is_err());
        assert!(spamhaus_json("<html>Service unavailable</html>").is_err());
        assert!(spamhaus_json("").is_err());
    }

    #[test]
    fn dates_are_formatted_in_utc() {
        assert_eq!(utc_date(0), "1970-01-01 00:00");
        assert_eq!(utc_date(951_782_400), "2000-02-29 00:00");
        assert_eq!(utc_date(1_797_596_804), "2026-12-18 12:26");
    }

    #[test]
    fn sudden_changes_in_size_are_held_back() {
        assert!(check_update(1800, 1700).is_ok());
        assert!(check_update(1800, 1000).is_ok());
        assert!(check_update(1800, 899).is_err());
        assert!(check_update(1800, 5400).is_ok());
        assert!(check_update(1800, 5401).is_err());
        // Tiny lists swing a lot; ratios mean little there.
        assert!(check_update(4, 1).is_ok());
        assert!(check_update(50, 400).is_ok());
    }

    #[test]
    fn downloads_are_spaced_out() {
        let day = REFRESH_SECS;
        let next = next_check("spamhaus_drop", 1_000_000, 1_000_000);
        assert!((1_000_000 + day..1_000_000 + day + MIN_INTERVAL_SECS).contains(&next), "{next}");
        assert_eq!(next, next_check("spamhaus_drop", 1_000_000, 1_000_000), "stable");
        // A failed attempt long after the last success waits an hour, not a day.
        assert_eq!(next_check("x", 1_000_000, 2_000_000), 2_000_000 + MIN_INTERVAL_SECS);
        assert!(preset("spamhaus_drop").unwrap().urls.iter().all(|u| crate::fetch::parse_https(u).is_ok()));
        assert!(preset("nope").is_none());
    }

    /// Reports what importing a real list keeps and drops:
    /// `set PHOSWIRE_LIST=C:\path\firehol_level1.netset` then
    /// `cargo test --lib real_list -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn real_list() {
        let path = std::env::var("PHOSWIRE_LIST").expect("set PHOSWIRE_LIST to a list file");
        let mut text = std::fs::read_to_string(&path).unwrap();
        if path.ends_with(".json") {
            let (nets, notice) = spamhaus_json(&text).unwrap();
            println!("{notice}");
            text = nets;
        }
        let lines = text.lines().filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#')).count();
        let parsed = parse(&text);
        println!(
            "{path}: {lines} entries -> {} kept; dropped {} reserved, {} too broad, {} invalid",
            parsed.nets.len(),
            parsed.reserved,
            parsed.too_broad,
            parsed.invalid
        );
        let reserved = reserved();
        assert!(parsed.nets.iter().all(|n| !reserved.iter().any(|r| r.overlaps(n))));
        assert!(parsed.nets.len() <= MAX_ENTRIES);
    }

    #[test]
    fn names_are_safe_file_names() {
        assert!(valid_name("firehol_level1"));
        assert!(valid_name("spamhaus-drop"));
        for bad in ["", "a/b", r"..\x", "a b", "x.txt", "é", &"a".repeat(65)] {
            assert!(!valid_name(bad), "{bad}");
        }
    }
}
