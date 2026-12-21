//! Persistent configuration: the operating mode and the whitelist.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use std::{fs, io};

/// The pseudo-path WFP reports for traffic originated by the kernel.
pub const SYSTEM_APP: &str = "System";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Zero trust: only whitelisted apps may connect.
    Normal,
    /// Outbound traffic is allowed and every app that connects is whitelisted.
    Learning,
    /// Phoswire filters are removed; only Windows Firewall applies.
    Disabled,
}

impl std::fmt::Display for Mode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Mode::Normal => "normal",
            Mode::Learning => "learning",
            Mode::Disabled => "disabled",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Manual,
    Learned,
}

/// Which addresses a rule lets its program reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// Only the local network (see [`crate::wfp::local_nets`]).
    Local,
    /// Any address.
    Any,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    /// Full path of the executable, or `System` for the kernel.
    pub path: String,
    /// Restrict the rule to one Windows service hosted in `path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// Also accept unsolicited inbound connections (servers).
    #[serde(default)]
    pub inbound: bool,
    pub source: Source,
    /// Unix seconds.
    pub added: u64,
    /// Never turn this rule into a version pattern (`allow --exact`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub exact: bool,
    /// Set by `allow --local` or `allow --anywhere`. Unset, the program's
    /// default applies (see [`default_scope`]), so rules saved before scopes
    /// existed get it too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<Scope>,
}

/// Where a rule's program may connect unless the rule says otherwise: the
/// kernel only to the local network, everything else anywhere.
///
/// The kernel's own traffic is file sharing and name broadcasts (SMB,
/// NetBIOS), which has no business on the internet. Any program, without
/// administrator rights, can make the kernel connect somewhere by opening a
/// `\\host\share` path, and Windows then offers the user's password hash to
/// whoever answers. Limiting `System` to the local network closes that.
pub fn default_scope(path: &str) -> Scope {
    if path.eq_ignore_ascii_case(SYSTEM_APP) {
        Scope::Local
    } else {
        Scope::Any
    }
}

/// Programs that come with Windows (PowerShell 7 from Microsoft) and that
/// attackers use to download and run code, or to send data out, because
/// they are on every machine and trusted by default. File names, lower case.
///
/// Paranoid mode ([`Config::paranoid`]) keeps these off the network unless
/// allowed by hand: a program that uses one in the background would
/// otherwise get it learned and trusted for good, and with it whatever else
/// runs it.
const ABUSED_TOOLS: &[&str] = &[
    "bitsadmin.exe",
    "certutil.exe",
    "cmstp.exe",
    "cscript.exe",
    "curl.exe",
    "finger.exe",
    "ftp.exe",
    "hh.exe",
    "installutil.exe",
    "msbuild.exe",
    "msdt.exe",
    "mshta.exe",
    "msiexec.exe",
    "powershell.exe",
    "powershell_ise.exe",
    "pwsh.exe",
    "regasm.exe",
    "regsvcs.exe",
    "regsvr32.exe",
    "rundll32.exe",
    "scp.exe",
    "sftp.exe",
    "ssh.exe",
    "tftp.exe",
    "wmic.exe",
    "wscript.exe",
];

/// True for one of the [`ABUSED_TOOLS`] in the Windows folder, or for
/// PowerShell 7 wherever it is installed. Copies of other tools elsewhere
/// (Git's `ssh.exe` and `curl.exe`, say) are ordinary programs.
pub fn abused_tool(path: &str) -> bool {
    let name = path.rsplit('\\').next().unwrap_or(path).to_lowercase();
    if !ABUSED_TOOLS.contains(&name.as_str()) {
        return false;
    }
    if name == "pwsh.exe" {
        return true;
    }
    let windows = format!("{}\\", crate::win::windows_dir()).to_lowercase();
    path.to_lowercase().starts_with(&windows)
}

/// The abused tools installed where Windows and PowerShell 7 put them, for
/// paranoid mode to block by path while learning. Copies elsewhere in the
/// Windows folder (`WinSxS`) are not looked for: there are tens of
/// thousands of folders there. Learning still never whitelists them.
pub fn abused_tool_files() -> Vec<String> {
    let win = crate::win::windows_dir();
    let mut dirs = vec![win.to_string()];
    for sys in ["System32", "SysWOW64"] {
        dirs.push(format!(r"{win}\{sys}"));
        dirs.push(format!(r"{win}\{sys}\WindowsPowerShell\v1.0"));
        dirs.push(format!(r"{win}\{sys}\OpenSSH"));
    }
    let subdirs = |dir: String, keep: fn(&str) -> bool| -> Vec<String> {
        let Ok(entries) = fs::read_dir(&dir) else { return Vec::new() };
        entries
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .filter_map(|e| e.file_name().to_str().map(String::from))
            .filter(|name| keep(name))
            .map(|name| format!(r"{dir}\{name}"))
            .collect()
    };
    for framework in ["Framework", "Framework64"] {
        dirs.extend(subdirs(format!(r"{win}\Microsoft.NET\{framework}"), |_| true));
    }
    let program_files = crate::win::program_files();
    dirs.extend(subdirs(format!(r"{program_files}\PowerShell"), |_| true));
    dirs.extend(subdirs(format!(r"{program_files}\WindowsApps"), |n| n.to_lowercase().starts_with("microsoft.powershell")));
    let mut files = Vec::new();
    for dir in &dirs {
        for name in ABUSED_TOOLS {
            let path = format!(r"{dir}\{name}");
            if abused_tool(&path) && fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
                files.push(path);
            }
        }
    }
    files
}

/// True for a rule paranoid mode holds out of force: one learning made for
/// an abused tool. Rules added by hand stay in force, so a tool can still
/// be used by allowing it deliberately.
pub fn suspended(paranoid: bool, rule: &Rule) -> bool {
    paranoid && rule.source == Source::Learned && abused_tool(&rule.path)
}

/// Compares names the way Windows does: ignoring case for every letter, not
/// only ASCII ones. WFP reports paths lower-cased, so without this a program
/// under `C:\Users\Émile` would get one rule from its events and a second
/// from its real path, and removing either would leave the other in force.
pub fn eq_ignore_case(a: &str, b: &str) -> bool {
    a.chars().flat_map(char::to_lowercase).eq(b.chars().flat_map(char::to_lowercase))
}

/// Drops the `\\?\` prefix that `canonicalize` puts in front of a path:
/// `\\?\C:\dir\app.exe` becomes `C:\dir\app.exe`, and
/// `\\?\UNC\server\share\app.exe` becomes `\\server\share\app.exe`.
///
/// Rules are compared with, and turned into version patterns from, the
/// plain form WFP reports, so the prefix must never reach the whitelist.
/// Paths that have no plain form (`\\?\Volume{...}\...`) are left as they are.
pub fn strip_verbatim(path: &str) -> String {
    if let Some(rest) = path.strip_prefix(r"\\?\") {
        if let Some(unc) = rest.strip_prefix(r"UNC\").or_else(|| rest.strip_prefix(r"unc\")) {
            return format!(r"\\{unc}");
        }
        let b = rest.as_bytes();
        if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
            return rest.to_string();
        }
    }
    path.to_string()
}

/// True for a rule path with a version wildcard (see [`version_pattern`]).
pub fn is_pattern(path: &str) -> bool {
    path.contains('*')
}

/// True when `s` is a version number of at least three parts, optionally
/// followed by a build suffix: `157.0.4341.60`, `4.18.26080.4-0`.
fn is_version(s: &str) -> bool {
    let (main, suffix) = match s.split_once('-') {
        Some((m, b)) => (m, Some(b)),
        None => (s, None),
    };
    let digits = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    main.split('.').count() >= 3 && main.split('.').all(digits) && suffix.is_none_or(digits)
}

/// Byte range of the last version number in one path segment.
fn version_span(seg: &str) -> Option<(usize, usize)> {
    let b = seg.as_bytes();
    let mut found = None;
    let mut i = 0;
    while i < b.len() {
        if !b[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let mut end = i;
        while end < b.len() && (b[end].is_ascii_digit() || b[end] == b'.') {
            end += 1;
        }
        let mut stop = end;
        while stop > i && b[stop - 1] == b'.' {
            stop -= 1;
        }
        // A build suffix such as Defender's `-0`.
        let mut with_suffix = stop;
        if stop == end && end + 1 < b.len() && b[end] == b'-' && b[end + 1].is_ascii_digit() {
            with_suffix = end + 1;
            while with_suffix < b.len() && b[with_suffix].is_ascii_digit() {
                with_suffix += 1;
            }
        }
        if is_version(&seg[i..with_suffix]) {
            found = Some((i, with_suffix));
        } else if is_version(&seg[i..stop]) {
            found = Some((i, stop));
        }
        i = end.max(with_suffix);
    }
    found
}

/// The rule path that keeps trusting a program across updates that install
/// each version into a folder of its own: the deepest folder in `path` whose
/// name contains a version number has that number replaced by `*`.
///
/// `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26080.4-0\MsMpEng.exe`
/// becomes `C:\ProgramData\Microsoft\Windows Defender\Platform\*\MsMpEng.exe`.
///
/// Only drive-letter paths qualify, and the file name itself is never
/// generalised. Whether the pattern is safe to trust depends on who may
/// create folders where the wildcard is, which is for the caller to check.
pub fn version_pattern(path: &str) -> Option<String> {
    let b = path.as_bytes();
    if is_pattern(path) || b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return None;
    }
    let mut segs: Vec<String> = path.split('\\').map(String::from).collect();
    let last_dir = segs.len().checked_sub(2)?;
    for i in (1..=last_dir).rev() {
        if let Some((start, end)) = version_span(&segs[i]) {
            segs[i] = format!("{}*{}", &segs[i][..start], &segs[i][end..]);
            return Some(segs.join("\\"));
        }
    }
    None
}

/// Whether one path segment matches a pattern segment, where `*` stands for
/// a version number. Both are expected in lower case.
fn segment_matches(pattern: &str, seg: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == seg,
        Some((pre, suf)) => {
            seg.len() >= pre.len() + suf.len()
                && seg.starts_with(pre)
                && seg.ends_with(suf)
                && is_version(&seg[pre.len()..seg.len() - suf.len()])
        }
    }
}

/// True when `path` is the rule path itself or, for a version pattern, any
/// version of it.
pub fn path_matches(rule_path: &str, path: &str) -> bool {
    if !is_pattern(rule_path) {
        return eq_ignore_case(rule_path, path);
    }
    let (pattern, path) = (rule_path.to_lowercase(), path.to_lowercase());
    let (mut ps, mut ss) = (pattern.split('\\'), path.split('\\'));
    loop {
        match (ps.next(), ss.next()) {
            (None, None) => return true,
            (Some(p), Some(s)) if segment_matches(p, s) => {}
            _ => return false,
        }
    }
}

/// A version pattern split at its wildcard into the folder that holds the
/// versions, the pattern for their names, and the rest of the path.
pub fn split_pattern(pattern: &str) -> Option<(&str, &str, &str)> {
    let star = pattern.find('*')?;
    let dir_end = pattern[..star].rfind('\\')?;
    let seg_end = star + pattern[star..].find('\\')?;
    Some((&pattern[..dir_end], &pattern[dir_end + 1..seg_end], &pattern[seg_end + 1..]))
}

/// Most versions of one program a pattern is expanded to; anything beyond
/// this is left out rather than turned into ever more filters.
pub const MAX_VERSIONS: usize = 16;

/// The files on disk that a version pattern matches (highest name first),
/// and whether more than [`MAX_VERSIONS`] were found.
pub fn expand_pattern(pattern: &str) -> io::Result<(Vec<String>, bool)> {
    let (dir, name, rest) = split_pattern(pattern)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("not a version pattern: {pattern}")))?;
    let name = name.to_lowercase();
    let mut found = Vec::new();
    for entry in fs::read_dir(dir)?.flatten() {
        // `file_type` does not follow links, so a junction is never a version.
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let Some(folder) = entry.file_name().to_str().map(String::from) else { continue };
        if !segment_matches(&name, &folder.to_lowercase()) {
            continue;
        }
        let path = format!("{dir}\\{folder}\\{rest}");
        if fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
            found.push(path);
        }
    }
    found.sort_by(|a, b| b.cmp(a));
    let more = found.len() > MAX_VERSIONS;
    found.truncate(MAX_VERSIONS);
    Ok((found, more))
}

impl Rule {
    pub fn same_subject(&self, path: &str, service: Option<&str>) -> bool {
        eq_ignore_case(&self.path, path)
            && match (self.service.as_deref(), service) {
                (None, None) => true,
                (Some(a), Some(b)) => eq_ignore_case(a, b),
                _ => false,
            }
    }

    pub fn subject(&self) -> String {
        match &self.service {
            Some(s) => format!("{} [service: {}]", self.path, s),
            None => self.path.clone(),
        }
    }

    /// The scope in force: the rule's own, or the program's default.
    pub fn scope(&self) -> Scope {
        self.scope.unwrap_or_else(|| default_scope(&self.path))
    }

    pub fn local_only(&self) -> bool {
        self.scope() == Scope::Local
    }

    /// True when this rule lets `path` (with `service`, for a shared host)
    /// connect at all: the same test as [`Config::covers`].
    pub fn covers(&self, path: &str, service: Option<&str>) -> bool {
        path_matches(&self.path, path) && (self.service.is_none() || self.same_subject(&self.path, service))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub mode: Mode,
    /// Unix seconds at which learning mode was switched on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub learning_since: Option<u64>,
    /// Unix seconds at which learning mode reverts to normal by itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub learning_until: Option<u64>,
    #[serde(default)]
    pub rules: Vec<Rule>,
    /// IP blocklists; the addresses themselves are kept in
    /// `blocklists\<name>.txt` (see [`crate::blocklist`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocklists: Vec<BlocklistInfo>,
    /// Paranoid mode: the built-in tools attackers often use ([`abused_tool`])
    /// stay off the network unless allowed by hand. Learning never
    /// whitelists them and blocks them while it runs, and the rules learning
    /// made for them before are suspended ([`suspended`]), not deleted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub paranoid: bool,
    /// Whether Windows services may connect while acting as a signed-in
    /// user (see [`Config::user_services_allowed`]). Unset: yes, except in
    /// paranoid mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_services: Option<bool>,
}

/// An imported IP blocklist.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlocklistInfo {
    pub name: String,
    /// Where it came from: a file, a URL, or a built-in list's title.
    pub source: String,
    /// Unix seconds of the last import or successful download.
    pub updated: u64,
    /// Networks kept after cleaning and merging.
    pub entries: usize,
    /// A built-in list (see [`crate::blocklist::PRESETS`]), downloaded daily.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    /// A list downloaded daily from this `https://` URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Unix seconds of the last download attempt, successful or not.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub checked: u64,
    /// Copyright and date that came with the data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
}

impl BlocklistInfo {
    /// True for a list Phoswire downloads by itself.
    pub fn downloaded(&self) -> bool {
        self.preset.is_some() || self.url.is_some()
    }
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl Default for Config {
    fn default() -> Self {
        Config {
            mode: Mode::Normal,
            learning_since: None,
            learning_until: None,
            rules: Vec::new(),
            blocklists: Vec::new(),
            paranoid: false,
            user_services: None,
        }
    }
}

impl Config {
    pub fn dir() -> PathBuf {
        PathBuf::from(crate::win::program_data()).join("Phoswire")
    }

    pub fn file() -> PathBuf {
        Self::dir().join("config.json")
    }

    /// Makes the data directory safe to trust and returns notes worth logging.
    ///
    /// `%ProgramData%` lets every user create files in new subfolders, so
    /// without this an unprivileged program could plant or take over the
    /// whitelist. The directory is restricted to SYSTEM and Administrators,
    /// and anything in it (or the directory itself) that an unprivileged
    /// user created is moved out of the way instead of being read.
    pub fn secure_dir() -> Result<Vec<String>, String> {
        let dir = Self::dir();
        let mut notes = Vec::new();
        if let Ok(meta) = fs::symlink_metadata(&dir) {
            if meta.file_type().is_symlink() || !meta.is_dir() || !crate::win::path_owner_trusted(&dir) {
                let aside = dir.with_file_name(format!("Phoswire.untrusted-{}", now()));
                fs::rename(&dir, &aside).map_err(|e| {
                    format!("{} is not owned by an administrator and cannot be moved aside: {e}", dir.display())
                })?;
                notes.push(format!(
                    "{} was not created by an administrator; moved it to {} and started fresh",
                    dir.display(),
                    aside.display()
                ));
            }
        }
        fs::create_dir_all(&dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
        // Not fatal: the ownership checks below and in `save` still hold, and
        // refusing a good whitelist over this would block the whole machine.
        if let Err(e) = crate::win::lock_down(&dir) {
            notes.push(e);
        }
        for entry in fs::read_dir(&dir).map_err(|e| format!("reading {}: {e}", dir.display()))?.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|e| e == "untrusted") {
                continue;
            }
            let link = entry.file_type().map(|t| t.is_symlink()).unwrap_or(true);
            if link || !crate::win::path_owner_trusted(&path) {
                let mut aside = path.clone().into_os_string();
                aside.push(".untrusted");
                match fs::rename(&path, &aside) {
                    Ok(()) => notes.push(format!(
                        "{} was not created by an administrator; ignored and renamed to *.untrusted",
                        path.display()
                    )),
                    Err(e) => return Err(format!("{} is untrusted and cannot be moved aside: {e}", path.display())),
                }
            }
        }
        Ok(notes)
    }

    pub fn load() -> io::Result<Config> {
        match fs::read(Self::file()) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(e),
        }
    }

    /// Write atomically so a crash never leaves a truncated whitelist behind.
    pub fn save(&self) -> io::Result<()> {
        use io::Write;
        let tmp = Self::dir().join("config.json.tmp");
        // Never write through a leftover: always a brand-new file of our own.
        let _ = fs::remove_file(&tmp);
        let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        file.write_all(&serde_json::to_vec_pretty(self).map_err(io::Error::other)?)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, Self::file())
    }

    pub fn find(&self, path: &str, service: Option<&str>) -> Option<usize> {
        self.rules.iter().position(|r| r.same_subject(path, service))
    }

    /// Like `find`, but a concrete path also finds the version pattern that
    /// covers it.
    pub fn find_matching(&self, path: &str, service: Option<&str>) -> Option<usize> {
        self.find(path, service).or_else(|| {
            self.rules.iter().position(|r| {
                is_pattern(&r.path) && path_matches(&r.path, path) && r.same_subject(&r.path, service)
            })
        })
    }

    /// Whether `svchost.exe` may make web connections (TCP 80 and 443) while
    /// acting as a signed-in user.
    ///
    /// Services such as Windows Update, BITS and Microsoft account sign-in
    /// take on the user's identity for some of their requests. All Windows
    /// then shows a filter is `svchost.exe` and the user, not the service,
    /// so a rule for the service does not match and the request is blocked
    /// however often the service is learned. The permit cannot be limited to
    /// one service for the same reason: BITS makes downloads for any program
    /// that asks, `bitsadmin` included, which is why paranoid mode leaves it
    /// out unless told otherwise.
    pub fn user_services_allowed(&self) -> bool {
        self.user_services.unwrap_or(!self.paranoid)
    }

    /// True when paranoid mode's default, not a choice made by hand, keeps
    /// such connections blocked: the case worth pointing out, because
    /// Windows Update fails without saying why.
    pub fn user_services_held(&self) -> bool {
        self.mode == Mode::Normal && self.user_services.is_none() && !self.user_services_allowed()
    }

    /// True when paranoid mode holds `rule` out of force (see [`suspended`]).
    pub fn suspends(&self, rule: &Rule) -> bool {
        suspended(self.paranoid, rule)
    }

    /// The rules in force: all of them but those paranoid mode suspends.
    pub fn active_rules(&self) -> impl Iterator<Item = &Rule> {
        self.rules.iter().filter(|r| !self.suspends(r))
    }

    /// True when `path` is already covered by a rule in force: exactly, by a
    /// version pattern, or by a rule for the whole executable.
    pub fn covers(&self, path: &str, service: Option<&str>) -> bool {
        self.active_rules().any(|r| r.covers(path, service))
    }

    /// The rules in force that let `path` (with `service`) connect.
    pub fn covering<'a>(&'a self, path: &'a str, service: Option<&'a str>) -> impl Iterator<Item = &'a Rule> + 'a {
        self.active_rules().filter(move |r| r.covers(path, service))
    }

    /// Turns every rule `versioned` has a pattern for into that pattern, and
    /// merges rules that end up the same. Returns `(old, new)` for each rule
    /// changed.
    pub fn generalize(&mut self, versioned: impl Fn(&str) -> Option<String>) -> Vec<(String, String)> {
        let mut changed = Vec::new();
        for rule in self.rules.iter_mut().filter(|r| !r.exact && !is_pattern(&r.path)) {
            if let Some(pattern) = versioned(&rule.path) {
                let old = rule.subject();
                rule.path = pattern;
                changed.push((old, rule.subject()));
            }
        }
        if !changed.is_empty() {
            self.merge_duplicates();
        }
        changed
    }

    /// Takes the `\\?\` prefix off rule paths saved by versions that left it
    /// on (see [`strip_verbatim`]), and merges rules that turn out to be the
    /// same, such as one added by hand with the prefix and one learned
    /// without it. Returns `(old, new)` for each rule changed.
    pub fn normalize_paths(&mut self) -> Vec<(String, String)> {
        let mut changed = Vec::new();
        for rule in &mut self.rules {
            let plain = strip_verbatim(&rule.path);
            if plain != rule.path {
                let old = rule.subject();
                rule.path = plain;
                changed.push((old, rule.subject()));
            }
        }
        if !changed.is_empty() {
            self.merge_duplicates();
        }
        changed
    }

    /// Folds rules for the same subject into the first of them: inbound
    /// access is kept if either had it, a rule added by hand stays one, and
    /// the earliest date is kept.
    fn merge_duplicates(&mut self) {
        let mut merged: Vec<Rule> = Vec::with_capacity(self.rules.len());
        for rule in std::mem::take(&mut self.rules) {
            let same = merged
                .iter_mut()
                .find(|m| m.exact == rule.exact && m.same_subject(&rule.path, rule.service.as_deref()));
            match same {
                Some(m) => {
                    m.inbound |= rule.inbound;
                    if rule.source == Source::Manual {
                        m.source = Source::Manual;
                    }
                    m.added = m.added.min(rule.added);
                    m.scope = m.scope.or(rule.scope);
                }
                None => merged.push(rule),
            }
        }
        self.rules = merged;
    }

    /// Adds a rule; returns false if an identical subject already existed
    /// (in which case `inbound` is only ever widened).
    pub fn add(&mut self, path: String, service: Option<String>, inbound: bool, source: Source) -> bool {
        if let Some(i) = self.find(&path, service.as_deref()) {
            self.rules[i].inbound |= inbound;
            return false;
        }
        self.rules.push(Rule { path, service, inbound, source, added: now(), exact: false, scope: None });
        true
    }
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_services_follow_paranoid_mode_unless_chosen() {
        // As saved before the setting existed.
        let mut cfg: Config = serde_json::from_str(r#"{"mode":"normal","rules":[]}"#).unwrap();
        assert!(cfg.user_services_allowed() && !cfg.user_services_held());
        assert!(!serde_json::to_string(&cfg).unwrap().contains("user_services"));
        cfg.paranoid = true;
        assert!(!cfg.user_services_allowed() && cfg.user_services_held());
        // Chosen by hand: paranoid mode does not change it, nor is it news.
        cfg.user_services = Some(false);
        assert!(!cfg.user_services_allowed() && !cfg.user_services_held());
        cfg.user_services = Some(true);
        let back: Config = serde_json::from_str(&serde_json::to_string(&cfg).unwrap()).unwrap();
        assert!(back.user_services_allowed() && !back.user_services_held());
    }

    #[test]
    fn rules_match_whatever_the_case_of_any_letter() {
        let rule = Rule {
            path: r"C:\Users\Émile\App\Über.exe".into(),
            service: None,
            inbound: false,
            source: Source::Learned,
            added: 0,
            exact: false,
            scope: None,
        };
        // What WFP reports for the same file.
        assert!(rule.same_subject(r"c:\users\émile\app\über.exe", None));
        assert!(!rule.same_subject(r"c:\users\emile\app\uber.exe", None));
        let cfg = Config { rules: vec![rule], ..Config::default() };
        assert!(cfg.covers(r"c:\users\émile\app\über.exe", None));
        assert_eq!(cfg.find(r"C:\USERS\ÉMILE\APP\ÜBER.EXE", None), Some(0));
    }

    #[test]
    fn versioned_folders_become_patterns() {
        let cases = [
            (
                r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26080.4-0\MsMpEng.exe",
                Some(r"C:\ProgramData\Microsoft\Windows Defender\Platform\*\MsMpEng.exe"),
            ),
            (
                r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\157.0.4341.60\msedgewebview2.exe",
                Some(r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\*\msedgewebview2.exe"),
            ),
            (
                r"C:\Program Files\WindowsApps\Microsoft.WindowsStore_22410.1401.5.0_x64__8wekyb3d8bbwe\WinStore.App.exe",
                Some(r"C:\Program Files\WindowsApps\Microsoft.WindowsStore_*_x64__8wekyb3d8bbwe\WinStore.App.exe"),
            ),
            (r"C:\Users\a\AppData\Local\Discord\app-1.0.9187\Discord.exe", Some(r"C:\Users\a\AppData\Local\Discord\app-*\Discord.exe")),
            // Deepest versioned folder only.
            (r"C:\Tools\1.0.0\bin\2.0.0\x.exe", Some(r"C:\Tools\1.0.0\bin\*\x.exe")),
            // Not versions: too few parts, the file name, no drive letter.
            (r"C:\Program Files\Microsoft Office\Office16\WINWORD.EXE", None),
            (r"C:\Program Files\Python 3.12\python.exe", None),
            (r"C:\Tools\tool-1.2.3.exe", None),
            (r"\\10.0.0.1\share\app.exe", None),
            (r"\device\harddiskvolume3\1.2.3\app.exe", None),
            ("System", None),
            (r"C:\Windows\System32\svchost.exe", None),
        ];
        for (path, want) in cases {
            assert_eq!(version_pattern(path).as_deref(), want, "{path}");
        }
    }

    #[test]
    fn patterns_match_only_versions_of_the_same_program() {
        let p = r"C:\ProgramData\Microsoft\Windows Defender\Platform\*\MsMpEng.exe";
        assert!(path_matches(p, r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26080.3-0\MsMpEng.exe"));
        assert!(path_matches(p, r"c:\programdata\microsoft\windows defender\platform\4.18.26090.1-0\msmpeng.exe"));
        assert!(path_matches(p, r"C:\ProgramData\Microsoft\Windows Defender\Platform\5.0.1\MsMpEng.exe"));
        for other in [
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\evil\MsMpEng.exe",
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe",
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1-0\x\MsMpEng.exe",
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1-0\MpCmdRun.exe",
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe",
            p,
        ] {
            assert!(!path_matches(p, other), "{other}");
        }
        let store = r"C:\Program Files\WindowsApps\Microsoft.WindowsStore_*_x64__8wekyb3d8bbwe\WinStore.App.exe";
        assert!(path_matches(store, r"C:\Program Files\WindowsApps\Microsoft.WindowsStore_22411.1.0.0_x64__8wekyb3d8bbwe\WinStore.App.exe"));
        assert!(!path_matches(store, r"C:\Program Files\WindowsApps\Microsoft.WindowsStore_22411.1.0.0_arm64__8wekyb3d8bbwe\WinStore.App.exe"));
        assert!(!path_matches(store, r"C:\Program Files\WindowsApps\Microsoft.WindowsStore_x_x64__8wekyb3d8bbwe\WinStore.App.exe"));
    }

    fn rule(path: &str, service: Option<&str>, inbound: bool, source: Source, added: u64) -> Rule {
        Rule { path: path.into(), service: service.map(Into::into), inbound, source, added, exact: false, scope: None }
    }

    #[test]
    fn generalizing_merges_versions_and_respects_exact_rules() {
        let old = r"C:\P\App\1.2.3\app.exe";
        let new = r"C:\P\App\1.2.4\app.exe";
        let mut pinned = rule(r"C:\P\Pinned\1.0.0\pin.exe", None, false, Source::Manual, 1);
        pinned.exact = true;
        let mut cfg = Config {
            rules: vec![
                rule(old, None, false, Source::Learned, 20),
                rule(r"C:\P\plain.exe", None, false, Source::Learned, 5),
                rule(new, None, true, Source::Manual, 30),
                pinned,
            ],
            ..Config::default()
        };
        let changed = cfg.generalize(|p| version_pattern(p).filter(|p| p.starts_with(r"C:\P\App")));
        assert_eq!(changed.len(), 2);
        assert_eq!(cfg.rules.len(), 3);
        let r = &cfg.rules[0];
        assert_eq!(r.path, r"C:\P\App\*\app.exe");
        assert!(r.inbound && r.source == Source::Manual && r.added == 20);
        assert!(cfg.rules[2].exact && !is_pattern(&cfg.rules[2].path));
        // Later versions are covered and found through the pattern.
        assert!(cfg.covers(r"C:\P\App\2.0.0\APP.EXE", None));
        assert_eq!(cfg.find_matching(r"C:\P\App\2.0.0\app.exe", None), Some(0));
        assert_eq!(cfg.find_matching(r"C:\P\App\2.0.0\app.exe", Some("svc")), None);
        // Patterns and exact rules are left alone the second time round.
        assert!(cfg.generalize(version_pattern).is_empty());
    }

    #[test]
    fn patterns_expand_to_the_versions_on_disk() {
        let root = std::env::temp_dir().join(format!("phoswire-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for (dir, file) in [("1.2.3", true), ("1.2.4", true), ("1.2.5", false), ("evil", true), ("2.0.0.1-0", true)] {
            fs::create_dir_all(root.join(dir)).unwrap();
            if file {
                fs::write(root.join(dir).join("app.exe"), b"").unwrap();
            }
        }
        let pattern = format!(r"{}\*\app.exe", root.display());
        let (found, more) = expand_pattern(&pattern).unwrap();
        let names: Vec<_> = found.iter().map(|p| p.rsplit('\\').nth(1).unwrap().to_string()).collect();
        assert_eq!(names, ["2.0.0.1-0", "1.2.4", "1.2.3"]);
        assert!(!more);
        assert!(found.iter().all(|p| path_matches(&pattern, p)));
        fs::remove_dir_all(&root).unwrap();
        assert!(expand_pattern(r"C:\no\such\phoswire\*\x.exe").is_err());
    }

    #[test]
    fn verbatim_prefixes_are_stripped() {
        let cases = [
            (r"\\?\C:\Program Files\App\app.exe", r"C:\Program Files\App\app.exe"),
            (r"\\?\UNC\server\share\app.exe", r"\\server\share\app.exe"),
            (r"C:\Program Files\App\app.exe", r"C:\Program Files\App\app.exe"),
            (r"\\server\share\app.exe", r"\\server\share\app.exe"),
            ("System", "System"),
            // No plain form: left alone rather than mangled.
            (r"\\?\Volume{0b1c2d3e-0000-0000-0000-100000000000}\app.exe", r"\\?\Volume{0b1c2d3e-0000-0000-0000-100000000000}\app.exe"),
            (r"\device\harddiskvolume3\app.exe", r"\device\harddiskvolume3\app.exe"),
        ];
        for (path, want) in cases {
            assert_eq!(strip_verbatim(path), want, "{path}");
        }
    }

    #[test]
    fn prefixed_rules_are_migrated_merged_and_generalized() {
        // As saved by builds whose `allow` kept the `\\?\` prefix: a manual
        // rule next to the rule learned for the same program, and a manual
        // rule in a versioned folder that never became a pattern.
        let saved = r#"{"mode":"normal","rules":[
            {"path":"\\\\?\\C:\\P\\Tool\\tool.exe","inbound":true,"source":"manual","added":50},
            {"path":"C:\\P\\Tool\\tool.exe","inbound":false,"source":"learned","added":10},
            {"path":"\\\\?\\C:\\P\\App\\1.2.3\\app.exe","inbound":false,"source":"manual","added":20},
            {"path":"\\\\?\\C:\\P\\Pinned\\1.0.0\\pin.exe","inbound":false,"source":"manual","added":30,"exact":true},
            {"path":"\\\\?\\UNC\\server\\share\\net.exe","inbound":false,"source":"manual","added":40}
        ]}"#;
        let mut cfg: Config = serde_json::from_str(saved).unwrap();
        let normalized = cfg.normalize_paths();
        assert_eq!(normalized.len(), 4);
        assert_eq!(cfg.rules.len(), 4, "the two rules for tool.exe are one");
        let tool = &cfg.rules[0];
        assert_eq!(tool.path, r"C:\P\Tool\tool.exe");
        assert!(tool.inbound && tool.source == Source::Manual && tool.added == 10);
        assert_eq!(cfg.rules[3].path, r"\\server\share\net.exe");

        // Plain paths match what WFP reports...
        assert!(cfg.covers(r"c:\p\tool\tool.exe", None));
        // ...and now follow updates, except where pinned to one version.
        let generalized = cfg.generalize(|p| version_pattern(p).filter(|p| p.starts_with(r"C:\P\")));
        assert_eq!(generalized.len(), 1, "{generalized:?}");
        assert_eq!(cfg.rules[1].path, r"C:\P\App\*\app.exe");
        assert!(cfg.covers(r"C:\P\App\1.2.4\app.exe", None));
        assert_eq!(cfg.rules[2].path, r"C:\P\Pinned\1.0.0\pin.exe");
        assert!(cfg.rules[2].exact);

        // A second start finds nothing left to do.
        assert!(cfg.normalize_paths().is_empty());
        assert!(cfg.generalize(version_pattern).is_empty());
    }

    #[test]
    fn configs_without_blocklists_parse_and_none_are_saved() {
        let cfg: Config = serde_json::from_str(r#"{"mode":"normal","rules":[]}"#).unwrap();
        assert!(cfg.blocklists.is_empty());
        assert!(!serde_json::to_string(&cfg).unwrap().contains("blocklists"));
        let with = Config {
            blocklists: vec![BlocklistInfo { name: "a".into(), source: r"C:\a.netset".into(), updated: 1, entries: 2, ..Default::default() }],
            ..Config::default()
        };
        let back: Config = serde_json::from_str(&serde_json::to_string(&with).unwrap()).unwrap();
        assert_eq!(back.blocklists, with.blocklists);
        // Imported lists save no download fields.
        assert!(!serde_json::to_string(&with).unwrap().contains("checked"));
        // As saved by 0.7 builds, before lists could be downloaded.
        let old: BlocklistInfo =
            serde_json::from_str(r#"{"name":"a","source":"C:\\a.netset","updated":1,"entries":2}"#).unwrap();
        assert!(!old.downloaded() && old.checked == 0);
    }

    #[test]
    fn old_rules_still_parse_and_exact_is_only_saved_when_set() {
        let r: Rule = serde_json::from_str(r#"{"path":"C:\\a.exe","inbound":false,"source":"manual","added":1}"#).unwrap();
        assert!(!r.exact);
        assert!(!serde_json::to_string(&r).unwrap().contains("exact"));
    }

    #[test]
    fn the_kernel_is_local_by_default_and_rules_can_say_otherwise() {
        // As saved before scopes existed: the kernel's rule becomes local.
        let saved = r#"{"mode":"normal","rules":[
            {"path":"System","inbound":false,"source":"learned","added":1},
            {"path":"C:\\a.exe","inbound":false,"source":"manual","added":1}
        ]}"#;
        let mut cfg: Config = serde_json::from_str(saved).unwrap();
        assert!(cfg.rules[0].local_only());
        assert!(!cfg.rules[1].local_only());
        // Only what was set is saved.
        assert!(!serde_json::to_string(&cfg).unwrap().contains("scope"));

        cfg.rules[0].scope = Some(Scope::Any);
        cfg.rules[1].scope = Some(Scope::Local);
        let back: Config = serde_json::from_str(&serde_json::to_string(&cfg).unwrap()).unwrap();
        assert!(!back.rules[0].local_only());
        assert!(back.rules[1].local_only());
        assert!(serde_json::to_string(&back).unwrap().contains(r#""scope":"any""#));
        assert_eq!(default_scope("system"), Scope::Local);
    }

    #[test]
    fn abused_tools_are_recognised_only_where_windows_keeps_them() {
        let win = crate::win::windows_dir();
        for path in [
            format!(r"{win}\System32\WindowsPowerShell\v1.0\powershell.exe"),
            format!(r"{win}\SysWOW64\rundll32.exe"),
            format!(r"{win}\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe"),
            // As WFP reports it.
            format!(r"{}\system32\curl.exe", win.to_lowercase()),
            r"C:\Program Files\PowerShell\7\pwsh.exe".into(),
            r"C:\Program Files\WindowsApps\Microsoft.PowerShell_*_x64__8wekyb3d8bbwe\pwsh.exe".into(),
        ] {
            assert!(abused_tool(&path), "{path}");
        }
        for path in [
            r"C:\Program Files\Git\usr\bin\ssh.exe".to_string(),
            r"C:\Program Files\Git\mingw64\bin\curl.exe".into(),
            format!(r"{win}\System32\svchost.exe"),
            format!(r"{win}\explorer.exe"),
            // A folder that merely starts with the Windows folder's name.
            format!(r"{win}Old\System32\powershell.exe"),
            "System".into(),
        ] {
            assert!(!abused_tool(&path), "{path}");
        }
    }

    #[test]
    fn paranoid_mode_suspends_only_learned_rules_for_abused_tools() {
        let ps = format!(r"{}\System32\WindowsPowerShell\v1.0\powershell.exe", crate::win::windows_dir());
        let rundll = format!(r"{}\System32\rundll32.exe", crate::win::windows_dir());
        let mut cfg = Config {
            rules: vec![
                rule(&ps, None, false, Source::Learned, 1),
                rule(&rundll, None, false, Source::Manual, 1),
                rule(r"C:\P\app.exe", None, false, Source::Learned, 1),
            ],
            ..Config::default()
        };
        // Off: every rule is in force.
        assert_eq!(cfg.active_rules().count(), 3);
        assert!(cfg.covers(&ps.to_lowercase(), None));

        cfg.paranoid = true;
        assert!(cfg.suspends(&cfg.rules[0]));
        assert!(!cfg.suspends(&cfg.rules[1]), "a rule added by hand stays in force");
        assert!(!cfg.suspends(&cfg.rules[2]));
        assert_eq!(cfg.active_rules().count(), 2);
        assert!(!cfg.covers(&ps.to_lowercase(), None));
        assert!(cfg.covers(&rundll, None));
        // Suspended, not deleted: still found for `allow` and `remove`.
        assert_eq!(cfg.find(&ps, None), Some(0));

        // Saved only when on, and configs without it parse as off.
        assert!(serde_json::to_string(&cfg).unwrap().contains(r#""paranoid":true"#));
        assert!(!serde_json::to_string(&Config::default()).unwrap().contains("paranoid"));
        let old: Config = serde_json::from_str(r#"{"mode":"normal","rules":[]}"#).unwrap();
        assert!(!old.paranoid);
    }

    #[test]
    fn the_abused_tools_on_disk_are_found() {
        let files = abused_tool_files();
        let ps = format!(r"{}\System32\WindowsPowerShell\v1.0\powershell.exe", crate::win::windows_dir());
        let rundll = format!(r"{}\System32\rundll32.exe", crate::win::windows_dir());
        for want in [&ps, &rundll] {
            assert!(files.iter().any(|f| f.eq_ignore_ascii_case(want)), "{want} not in {files:?}");
        }
        assert!(files.iter().all(|f| abused_tool(f)), "{files:?}");
    }
}
