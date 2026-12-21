//! The firewall core, and the Windows service that hosts it.

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::{Duration, Instant};

use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceDependency, ServiceErrorControl, ServiceExitCode, ServiceFailureActions,
    ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use crate::blocklist::{self, Net};
use crate::config::{self, BlocklistInfo, Config, Mode, Source};
use crate::conns;
use crate::ipc::{self, Blocked, BlocklistHit, Counters, LocalDns, Reply, Request, Status};
use crate::wfp::{self, Engine, NetEvent};
use crate::win;

pub const SERVICE_NAME: &str = "Phoswire";
const MAX_BLOCKED: usize = 500;
const MAX_UNRESOLVED: usize = 50;
const PORT_CACHE_TTL: Duration = Duration::from_secs(10);
const SOCKET_POLL: Duration = Duration::from_millis(250);
/// Net events waiting to be processed; beyond this they are dropped.
const EVENT_QUEUE: usize = 4096;
/// Learning left on this long without an end time earns a warning in `status`.
const LEARNING_NAG_SECS: u64 = 24 * 3600;
/// How long the service may take to get its filters in place.
const START_TIMEOUT: Duration = Duration::from_secs(30);
/// How often a failed attempt to end the learning period is repeated.
const EXPIRE_RETRY: Duration = Duration::from_secs(30);
/// How often the installed filters are checked against the engine.
const FILTER_CHECK: Duration = Duration::from_secs(30);
/// How often the whitelist is resolved against the disk again, so that new
/// versions of a program and rules that could not be resolved before (a
/// drive not yet mounted at boot) get their filters.
const RULE_REFRESH: Duration = Duration::from_secs(60);
/// The soonest the whitelist is resolved again after a whitelisted program
/// was blocked anyway.
const REFRESH_MIN: Duration = Duration::from_secs(10);
/// How long after starting the first scheduled blocklist download may run.
const FETCH_START_DELAY: Duration = Duration::from_secs(120);
/// How often downloaded blocklists are checked for being due.
const FETCH_POLL: Duration = Duration::from_secs(60);
/// A downloaded list this old earns a warning in `status`.
const STALE_SECS: u64 = 3 * 86_400;

/// How long the answer to who does this machine's name lookups is reused.
const LOCAL_DNS_TTL: Duration = Duration::from_secs(5);

/// The programs on this machine that Windows sends its name lookups to.
fn local_dns() -> Vec<LocalDns> {
    let mut services = None;
    let mut found = Vec::new();
    for pid in win::local_dns_pids() {
        let Some(path) = win::process_path(pid) else { continue };
        let mut service = None;
        if win::is_svchost(&path) {
            let hosted = services.get_or_insert_with(win::services_by_pid).get(&pid);
            // Without the service there is no rule to suggest: allowing all
            // of svchost.exe is not one.
            let Some(name) = hosted.and_then(|s| s.first()) else { continue };
            service = Some(name.clone());
        }
        found.push(LocalDns { path, service });
    }
    found
}

/// The first of `programs` that has no rule in force. Only in normal mode:
/// otherwise nothing outbound is blocked by default.
fn blocked_dns<'a>(cfg: &Config, programs: &'a [LocalDns]) -> Option<&'a LocalDns> {
    programs.iter().find(|p| cfg.mode == Mode::Normal && !cfg.covers(&p.path, p.service.as_deref()))
}

/// The version pattern to trust in place of `path`, if `path` is in a
/// versioned folder and only administrators can add versions next to it.
fn versioned(path: &str) -> Option<String> {
    config::version_pattern(path).filter(|p| win::pattern_protected(p))
}

/// Every list's networks in one set, merged.
fn merge_lists(lists: &[(String, Vec<Net>)]) -> Vec<Net> {
    blocklist::aggregate(lists.iter().flat_map(|(_, nets)| nets.iter().copied()).collect())
}

/// Writes a file that must not exist yet, so nothing is ever written through
/// a leftover someone else planted.
fn write_new(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn protocol_name(p: u8) -> String {
    match p {
        1 => "ICMP".into(),
        6 => "TCP".into(),
        17 => "UDP".into(),
        58 => "ICMPv6".into(),
        other => format!("protocol {other}"),
    }
}

/// Set once the data directory has been verified; until then nothing is
/// written there, because it may be under an unprivileged user's control.
static LOG_TO_FILE: AtomicBool = AtomicBool::new(false);

pub fn log(msg: &str) {
    eprintln!("{msg}");
    if !LOG_TO_FILE.load(Ordering::Relaxed) {
        return;
    }
    let path = Config::dir().join("phoswire.log");
    if std::fs::metadata(&path).map(|m| m.len() > 1_000_000).unwrap_or(false) {
        let _ = std::fs::rename(&path, Config::dir().join("phoswire.log.old"));
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{} {msg}", config::now());
    }
}

fn allow_events_marker() -> PathBuf {
    Config::dir().join("allow-events.ours")
}

// ---------------------------------------------------------------------------
// Core
// ---------------------------------------------------------------------------

pub struct Core {
    cfg: Config,
    engine: Engine,
    warnings: Vec<String>,
    unresolved: Vec<String>,
    /// Built-in tools attackers often use that learning saw connecting and
    /// left out of the whitelist (see `config::abused_tool`).
    held: Vec<String>,
    blocked: HashMap<String, Blocked>,
    /// (protocol, v6, local port) -> services of the owning process.
    port_cache: HashMap<(u8, bool, u16), (Instant, Vec<String>)>,
    /// Processes the socket poller has already dealt with this learning session.
    polled: HashSet<u32>,
    polled_reset: Instant,
    counters: Counters,
    /// The last look at who does this machine's name lookups.
    local_dns: Option<(Instant, Vec<LocalDns>)>,
    /// Why the data directory cannot be trusted. While set, nothing is read
    /// from or written to it and the configuration lives in memory only.
    storage_problem: Option<String>,
    /// A change was applied but deliberately not saved (see `storage_problem`).
    unsaved: bool,
    /// Why the last attempt to end the learning period failed, and when to
    /// try again.
    expire_error: Option<String>,
    expire_retry: Option<Instant>,
    filters_checked: Instant,
    /// The last attempt to reinstall missing filters failed (logged once).
    repair_failed: bool,
    /// When the filters were last built from the whitelist.
    refreshed: Instant,
    /// A whitelisted program was blocked; resolve the whitelist again soon.
    refresh_due: bool,
    /// The last refresh failed to install its filters (logged once).
    refresh_failed: bool,
    /// The filters have been removed for good; housekeeping must not put
    /// them back.
    stopped: bool,
    /// The networks of each blocklist in `cfg.blocklists`, by name.
    lists: Vec<(String, Vec<Net>)>,
    /// All lists merged: what the blocklist filters are made from.
    merged: Vec<Net>,
    /// (program, remote address) -> hits.
    blocklist_hits: HashMap<String, BlocklistHit>,
    /// Why the blocklist filters could not be installed; retried with the
    /// filter check while set.
    blocklist_error: Option<String>,
    /// Blocklists in the config whose addresses could not be read.
    blocklist_problems: Vec<String>,
    /// Downloaded lists whose last download failed, and why.
    fetch_errors: HashMap<String, String>,
    /// URL -> Unix seconds of the last download attempt, so that no source
    /// is asked more often than it allows, however the requests come.
    last_fetch: HashMap<String, u64>,
}

/// A download to do for one list.
pub struct FetchJob {
    /// The list as it will be recorded; `updated`, `checked`, `entries` and
    /// `notice` are filled in from the download.
    info: BlocklistInfo,
    urls: Vec<String>,
    format: blocklist::Format,
    /// Asked for with `blocklist add`, so the list may not exist yet.
    adding: bool,
    /// Skip the check for a sudden change in size.
    force: bool,
}

impl Core {
    pub fn start() -> Result<(Core, Receiver<NetEvent>), String> {
        let mut storage_problem = None;
        let mut cfg = match Config::secure_dir() {
            Ok(notes) => {
                LOG_TO_FILE.store(true, Ordering::Relaxed);
                notes.iter().for_each(|n| log(n));
                match Config::load() {
                    Ok(cfg) => cfg,
                    Err(e) => {
                        // Fail closed: an unreadable whitelist means nothing is trusted.
                        log(&format!("config unreadable ({e}); starting with an empty whitelist"));
                        let _ = std::fs::rename(Config::file(), Config::dir().join("config.json.bad"));
                        Config::default()
                    }
                }
            }
            Err(e) => {
                // Fail closed here too: a data directory someone else controls
                // is not read from and not written to (`commit` checks this).
                log(&format!("{e}; starting with an empty whitelist that will not be saved"));
                storage_problem = Some(e);
                Config::default()
            }
        };
        if cfg.mode == Mode::Learning && cfg.learning_until.is_some_and(|t| config::now() >= t) {
            // The period ran out while the service was down. Switch before any
            // filter is installed, so outbound is not reopened even briefly.
            cfg.mode = Mode::Normal;
            cfg.learning_since = None;
            cfg.learning_until = None;
            log("the learning period ended while the service was not running; mode set to normal");
            if let Err(e) = cfg.save() {
                log(&format!("saving the config failed: {e}"));
            }
        }
        if cfg.mode == Mode::Learning && cfg.learning_since.is_none() {
            cfg.learning_since = Some(config::now());
        }
        // Rules added by hand with earlier builds kept the `\\?\` prefix, which kept
        // them from matching what WFP reports and from becoming version
        // patterns. Done first, so that `generalize` below sees plain paths.
        let normalized = cfg.normalize_paths();
        for (old, new) in &normalized {
            log(&format!("rule path {old} is now {new}"));
        }
        // Rules from before version patterns existed, or made for a single
        // version with a pattern now possible, follow the program from now on.
        let generalized = cfg.generalize(versioned);
        for (old, new) in &generalized {
            log(&format!("{old} now covers every version: {new}"));
        }
        if (!normalized.is_empty() || !generalized.is_empty()) && storage_problem.is_none() {
            if let Err(e) = cfg.save() {
                log(&format!("saving the config failed: {e}"));
            }
        }
        let mut engine = Engine::open()?;
        if storage_problem.is_none() && allow_events_marker().exists() {
            // A previous run turned on the reporting of allowed connections
            // and died before turning it off; `reapply` below now will.
            engine.adopt_allow_events();
        }
        let (tx, rx) = mpsc::sync_channel(EVENT_QUEUE);
        if let Err(e) = engine.subscribe(tx) {
            log(&format!("{e}; learning mode and the blocked list will not work"));
        }
        let mut core = Core {
            cfg,
            engine,
            warnings: Vec::new(),
            unresolved: Vec::new(),
            held: Vec::new(),
            blocked: HashMap::new(),
            port_cache: HashMap::new(),
            polled: HashSet::new(),
            polled_reset: Instant::now(),
            counters: Counters::default(),
            local_dns: None,
            storage_problem,
            unsaved: false,
            expire_error: None,
            expire_retry: None,
            filters_checked: Instant::now(),
            repair_failed: false,
            refreshed: Instant::now(),
            refresh_due: false,
            refresh_failed: false,
            stopped: false,
            lists: Vec::new(),
            merged: Vec::new(),
            blocklist_hits: HashMap::new(),
            blocklist_error: None,
            blocklist_problems: Vec::new(),
            fetch_errors: HashMap::new(),
            last_fetch: HashMap::new(),
        };
        // Carried over from before the restart, so a restart is no way
        // round the minimum interval.
        for info in core.cfg.blocklists.iter().filter(|b| b.downloaded()) {
            if let Ok(job) = core.job_for(info, false, false) {
                for url in job.urls {
                    core.last_fetch.insert(url, info.checked);
                }
            }
        }
        core.load_blocklists();
        let (specs, warnings) = wfp::build_policy(&core.cfg);
        core.install(&specs, warnings)?;
        // The whitelist is what keeps the machine safe; a blocklist that
        // cannot be installed is reported and retried, not a reason to fail.
        if let Err(e) = core.sync_blocklist() {
            log(&format!("installing the blocklist filters failed: {e}"));
        }
        log(&format!(
            "started: mode {}, {} rules, {} filters, {} blocklist filters",
            core.cfg.mode,
            core.cfg.rules.len(),
            core.engine.filter_count(),
            core.engine.blocklist_count()
        ));
        core.blocklist_problems.iter().for_each(|p| log(p));
        Ok((core, rx))
    }

    /// Pushes the current configuration into WFP.
    fn reapply(&mut self) -> Result<(), String> {
        let (specs, warnings) = wfp::build_policy(&self.cfg);
        self.install(&specs, warnings)?;
        self.sync_blocklist()
    }

    /// Reads the saved addresses of every blocklist in the config. A list
    /// that cannot be read stays in the config, blocks nothing, and is
    /// reported in `status` until it is imported again.
    fn load_blocklists(&mut self) {
        self.lists.clear();
        self.blocklist_problems.clear();
        if self.storage_problem.is_some() {
            if !self.cfg.blocklists.is_empty() {
                self.blocklist_problems.push("blocklists are not loaded while the data directory cannot be trusted".into());
            }
            return;
        }
        for info in &self.cfg.blocklists {
            let path = blocklist::file(&info.name);
            // The data directory is locked down, but files below it are not
            // checked by `secure_dir`.
            let read = match crate::win::path_owner_trusted(&path) {
                true => std::fs::read_to_string(&path).map_err(|e| e.to_string()),
                false => Err("missing, or not created by an administrator".into()),
            };
            match read {
                Ok(text) => self.lists.push((info.name.clone(), blocklist::parse(&text).nets)),
                Err(e) => self.blocklist_problems.push(format!(
                    "blocklist `{}` blocks nothing: {} is unreadable ({e}); import it again with `phoswire blocklist add`",
                    info.name,
                    path.display()
                )),
            }
        }
        self.merged = merge_lists(&self.lists);
    }

    /// Makes the blocklist filters match the lists and the mode.
    fn sync_blocklist(&mut self) -> Result<(), String> {
        let nets: &[Net] = if self.cfg.mode == Mode::Disabled { &[] } else { &self.merged };
        let specs = wfp::build_blocklist(nets);
        if self.engine.blocklist_is_current(&specs) && self.blocklist_error.is_none() {
            return Ok(());
        }
        let result = self.engine.apply_blocklist(&specs);
        self.blocklist_error = result.as_ref().err().cloned();
        result
    }

    fn install(&mut self, specs: &[wfp::FilterSpec], warnings: Vec<String>) -> Result<(), String> {
        self.engine.apply(specs)?;
        self.refreshed = Instant::now();
        self.warnings = warnings;
        if let Err(e) = self.engine.set_allow_events(self.cfg.mode == Mode::Learning) {
            self.warnings.push(e);
        }
        self.record_allow_events();
        Ok(())
    }

    /// Keeps a marker file for as long as the machine-wide "report allowed
    /// connections" flag is on because of us. The flag outlives the process,
    /// so without the marker a service that crashed while learning would
    /// come back, find the flag on, take it for someone else's and leave it.
    fn record_allow_events(&self) {
        if self.storage_problem.is_some() {
            return;
        }
        let marker = allow_events_marker();
        match (self.engine.allow_events_ours(), marker.exists()) {
            (true, false) => drop(std::fs::write(&marker, b"")),
            (false, true) => drop(std::fs::remove_file(&marker)),
            _ => {}
        }
    }

    /// Switches to `new`, rolling back if WFP rejects it.
    fn commit(&mut self, new: Config) -> Result<(), String> {
        let old = std::mem::replace(&mut self.cfg, new);
        if let Err(e) = self.reapply() {
            self.cfg = old;
            let _ = self.reapply();
            return Err(e);
        }
        if self.storage_problem.is_some() {
            // The data directory is under someone else's control: writing
            // there would let them steer where this process creates files.
            self.unsaved = true;
            return Ok(());
        }
        self.cfg.save().map_err(|e| format!("applied, but saving the config failed: {e}"))
    }

    pub fn shutdown(&mut self) {
        self.stopped = true;
        let _ = self.engine.apply(&[]);
        let _ = self.engine.apply_blocklist(&[]);
        let _ = self.engine.set_allow_events(false);
        self.record_allow_events();
    }

    pub fn handle(&mut self, req: Request) -> Reply {
        self.unsaved = false;
        match (self.handle_inner(req), &self.storage_problem) {
            // Tell the caller when what they just changed will not survive a restart.
            (Ok(Reply::Done { message }), Some(why)) if self.unsaved => Reply::Done {
                message: format!("{message}\nnot saved, and lost when the service stops: {why}"),
            },
            (Ok(reply), _) => reply,
            (Err(message), _) => Reply::Error { message },
        }
    }

    /// The program that does this machine's name lookups, if it is blocked.
    /// It is only ever pointed out, never allowed automatically: malware
    /// could take its place.
    fn dns_blocked(&mut self) -> Option<LocalDns> {
        if self.local_dns.as_ref().is_none_or(|(at, _)| at.elapsed() >= LOCAL_DNS_TTL) {
            self.local_dns = Some((Instant::now(), local_dns()));
        }
        let (_, programs) = self.local_dns.as_ref()?;
        blocked_dns(&self.cfg, programs).cloned()
    }

    /// True once a timed learning period has run out but the mode has not
    /// (yet) been switched back.
    fn learning_overdue(&self) -> bool {
        self.cfg.mode == Mode::Learning && self.cfg.learning_until.is_some_and(|t| config::now() >= t)
    }

    fn handle_inner(&mut self, req: Request) -> Result<Reply, String> {
        let done = |message: String| Ok(Reply::Done { message });
        match req {
            Request::Status => {
                let mut warnings = self.warnings.clone();
                if let Some(why) = &self.storage_problem {
                    warnings.push(format!(
                        "changes are not saved and will be lost when the service stops: {why}"
                    ));
                }
                if let Some(dns) = self.dns_blocked() {
                    warnings.push(format!(
                        "Windows sends its name lookups to {}, which is not whitelisted, so most connections, Windows \
                         Update included, will probably fail. If you installed it, allow it: {}",
                        dns.path,
                        dns.allow_command()
                    ));
                }
                // Ask the engine rather than trusting our own bookkeeping:
                // another WFP tool may have removed filters behind our back.
                let installed = self.engine.filter_count();
                let missing = self.engine.missing_filters();
                if missing > 0 {
                    warnings.push(format!(
                        "{missing} of {installed} filters are no longer in the Windows filter engine, so traffic is \
                         not being filtered as configured; reinstalling them is retried every {}s",
                        FILTER_CHECK.as_secs()
                    ));
                }
                if let Some(e) = &self.blocklist_error {
                    warnings.push(format!(
                        "the blocklist filters could not be installed, so listed addresses are not blocked: {e}; \
                         retried every {}s",
                        FILTER_CHECK.as_secs()
                    ));
                }
                warnings.extend(self.blocklist_problems.iter().cloned());
                let now = config::now();
                for b in self.cfg.blocklists.iter().filter(|b| b.downloaded()) {
                    let since = format!("the copy from {} UTC stays in force", blocklist::utc_date(b.updated));
                    match self.fetch_errors.get(&b.name) {
                        Some(e) => warnings.push(format!("blocklist `{}`: the last download failed ({e}); {since}", b.name)),
                        None if now.saturating_sub(b.updated) > STALE_SECS => {
                            warnings.push(format!("blocklist `{}` has not been updated for {} days; {since}", b.name, now.saturating_sub(b.updated) / 86_400))
                        }
                        None => {}
                    }
                }
                if let (true, Some(e)) = (self.learning_overdue(), &self.expire_error) {
                    warnings.push(format!(
                        "the learning period is over but switching to normal failed, so outbound traffic is \
                         still open: {e}"
                    ));
                }
                let learning = self.cfg.mode == Mode::Learning;
                if learning && self.cfg.learning_until.is_none() {
                    let on_for = config::now().saturating_sub(self.cfg.learning_since.unwrap_or(u64::MAX));
                    if on_for >= LEARNING_NAG_SECS {
                        warnings.push(format!(
                            "learning mode has been on for {} day(s); outbound traffic is unfiltered until you run `phoswire mode normal`",
                            on_for / 86_400
                        ));
                    }
                }
                Ok(Reply::Status(Status {
                    version: env!("CARGO_PKG_VERSION").into(),
                    mode: self.cfg.mode,
                    learning_since: self.cfg.learning_since.filter(|_| learning),
                    learning_until: self.cfg.learning_until.filter(|_| learning),
                    rules: self.cfg.rules.len(),
                    filters: installed - missing,
                    blocklists: self.cfg.blocklists.len(),
                    blocklist_filters: self.engine.blocklist_count(),
                    warnings,
                    unresolved: self.unresolved.clone(),
                    held: self.held.clone(),
                    paranoid: self.cfg.paranoid,
                    suspended: self.cfg.rules.iter().filter(|r| self.cfg.suspends(r)).count(),
                    counters: self.counters.clone(),
                }))
            }
            Request::SetMode { mode, hours } => {
                if hours.is_some() && mode != Mode::Learning {
                    return Err("--hours only applies to learning mode".into());
                }
                if hours == Some(0) {
                    return Err("--hours must be at least 1".into());
                }
                let mut new = self.cfg.clone();
                new.mode = mode;
                let now = config::now();
                new.learning_since = (mode == Mode::Learning).then_some(now);
                new.learning_until = hours.map(|h| now + u64::from(h) * 3600);
                self.commit(new)?;
                self.expire_error = None;
                self.expire_retry = None;
                if mode == Mode::Learning {
                    self.unresolved.clear();
                    self.held.clear();
                    self.polled.clear();
                }
                log(&format!("mode set to {mode}"));
                done(match hours {
                    Some(h) => format!("mode: {mode} (reverts to normal in {h}h)"),
                    None => format!("mode: {mode}"),
                })
            }
            Request::Allow { path, service, inbound, outbound_only, exact, scope } => {
                // Whatever the client sent, the whitelist only holds plain paths.
                let path = config::strip_verbatim(&path);
                // Validate up front so a typo is an error, not a silent no-op.
                wfp::app_id(&path)?;
                if let Some(s) = &service {
                    win::service_sd(s)?;
                }
                let target = match exact {
                    true => path.clone(),
                    false => versioned(&path).unwrap_or_else(|| path.clone()),
                };
                let mut new = self.cfg.clone();
                let added = new.add(target.clone(), service.clone(), inbound, Source::Manual);
                if exact {
                    if let Some(i) = new.find(&target, service.as_deref()) {
                        new.rules[i].exact = true;
                    }
                } else {
                    // Fold rules for other single versions into the pattern.
                    new.generalize(versioned);
                }
                if outbound_only {
                    if let Some(i) = new.find(&target, service.as_deref()) {
                        new.rules[i].inbound = false;
                    }
                }
                let old = self.cfg.find(&target, service.as_deref()).map(|i| &self.cfg.rules[i]);
                let old_scope = old.map(|r| r.scope());
                let was_suspended = old.is_some_and(|r| self.cfg.suspends(r));
                if let Some(i) = new.find(&target, service.as_deref()) {
                    // Allowing a rule by hand is a decision, whoever made it
                    // first; in paranoid mode it also ends a suspension.
                    new.rules[i].source = Source::Manual;
                    if let Some(scope) = scope {
                        new.rules[i].scope = Some(scope);
                    }
                }
                let local_only = new.find(&target, service.as_deref()).is_some_and(|i| new.rules[i].local_only());
                self.commit(new)?;
                self.blocked.retain(|_, b| !config::path_matches(&target, &b.path));
                self.held.retain(|h| !config::path_matches(&target, h));
                log(&format!(
                    "allowed {target} (service {service:?}, inbound {inbound}{})",
                    if local_only { ", local network only" } else { "" }
                ));
                let rescoped = old_scope.is_some_and(|s| (s == config::Scope::Local) != local_only);
                let mut what = target.clone();
                if config::is_pattern(&target) {
                    what.push_str("\n(any version of it; `allow --exact` allows only the one given)");
                }
                if local_only {
                    what.push_str(&format!(
                        "\n(local network only; `phoswire allow {target} --anywhere` lets it reach the internet)"
                    ));
                }
                done(match (added, rescoped) {
                    _ if was_suspended => format!("allowed again (added by hand, so paranoid mode keeps it): {what}"),
                    (true, _) => format!("allowed: {what}"),
                    (false, true) if local_only => format!("now limited to the local network: {what}"),
                    (false, true) => format!("now allowed to reach anywhere: {what}"),
                    (false, false) => format!("already allowed: {what}"),
                })
            }
            Request::Remove { path, service } => {
                let path = config::strip_verbatim(&path);
                let index = self
                    .cfg
                    .find_matching(&path, service.as_deref())
                    .ok_or_else(|| format!("no rule for {path}"))?;
                self.remove_at(index)
            }
            Request::RemoveIndex { index } => {
                if index == 0 || index > self.cfg.rules.len() {
                    return Err(format!("no rule #{index}"));
                }
                self.remove_at(index - 1)
            }
            Request::List => Ok(Reply::Rules { rules: self.cfg.rules.clone(), paranoid: self.cfg.paranoid }),
            Request::SetParanoid { on } => self.set_paranoid(on),
            Request::Blocked => {
                let mut entries: Vec<Blocked> = self.blocked.values().cloned().collect();
                entries.sort_by_key(|b| std::cmp::Reverse(b.last));
                Ok(Reply::Blocked {
                    entries,
                    user_services_held: self.cfg.user_services_held(),
                    dns_blocked: self.dns_blocked(),
                })
            }
            Request::ClearBlocked => {
                self.blocked.clear();
                done("blocked list cleared".into())
            }
            // Normally answered by `answer` without the lock; kept for completeness.
            Request::Connections => {
                let rules: Vec<_> = self.cfg.active_rules().cloned().collect();
                Ok(Reply::Connections {
                    mode: self.cfg.mode,
                    paranoid: self.cfg.paranoid,
                    apps: conns::collect(&rules),
                })
            }
            Request::BlocklistAdd { name, path: Some(path), url: None } => self.add_blocklist(name, path),
            Request::BlocklistAdd { path: Some(_), url: Some(_), .. } => Err("give a file or --url, not both".into()),
            // Downloads are run by `answer`, which does not hold the lock meanwhile.
            Request::BlocklistAdd { path: None, .. } | Request::BlocklistUpdate { .. } => {
                Err("downloads are not handled here".into())
            }
            Request::BlocklistRemove { name } => self.remove_blocklist(&name),
            Request::Blocklists => Ok(Reply::Blocklists {
                lists: self.cfg.blocklists.clone(),
                filters: self.engine.blocklist_count(),
                errors: self.fetch_errors.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            }),
            Request::BlocklistHits => {
                let mut hits: Vec<BlocklistHit> = self.blocklist_hits.values().cloned().collect();
                hits.sort_by_key(|h| std::cmp::Reverse(h.last));
                Ok(Reply::BlocklistHits { hits })
            }
            Request::ClearBlocklistHits => {
                self.blocklist_hits.clear();
                done("blocklist hits cleared".into())
            }
        }
    }

    /// Imports (or re-imports) a blocklist from a file. The cleaned list is
    /// written next to the config under a temporary name, the filters are
    /// changed, and only then does the file take its real name, so a failure
    /// at any step leaves the previous list in force.
    fn add_blocklist(&mut self, name: String, path: String) -> Result<Reply, String> {
        if !blocklist::valid_name(&name) {
            return Err(format!("`{name}` is not a usable name: use 1 to 64 letters, digits, `-` and `_`"));
        }
        let path = config::strip_verbatim(&path);
        let size = std::fs::metadata(&path).map_err(|e| format!("cannot read {path}: {e}"))?.len();
        if size > blocklist::MAX_FILE {
            return Err(format!("{path} is larger than {} MiB; that is not a blocklist", blocklist::MAX_FILE >> 20));
        }
        let bytes = std::fs::read(&path).map_err(|e| format!("cannot read {path}: {e}"))?;
        let parsed = blocklist::parse(&String::from_utf8_lossy(&bytes));
        let info = BlocklistInfo { name, source: path, updated: config::now(), entries: parsed.nets.len(), ..Default::default() };
        self.install_list(info, &parsed).map(|message| Reply::Done { message })
    }

    /// Puts `parsed` in force as the list `info` describes, adding it or
    /// replacing the list of that name. The cleaned list is written next to
    /// the config under a temporary name, the filters are changed, and only
    /// then does the file take its real name, so a failure at any step
    /// leaves the previous list in force.
    fn install_list(&mut self, info: BlocklistInfo, parsed: &blocklist::Parsed) -> Result<String, String> {
        let name = info.name.clone();
        let dropped = format!(
            "{} private or reserved, {} broader than /8 or /16, {} lines not an address",
            parsed.reserved, parsed.too_broad, parsed.invalid
        );
        if parsed.nets.is_empty() {
            return Err(format!("{} has no usable entries ({dropped})", info.source));
        }

        let mut lists = self.lists.clone();
        match lists.iter_mut().find(|(n, _)| *n == name) {
            Some(list) => list.1 = parsed.nets.clone(),
            None => lists.push((name.clone(), parsed.nets.clone())),
        }
        let merged = merge_lists(&lists);
        if merged.len() > blocklist::MAX_ENTRIES {
            return Err(format!(
                "with this list the blocklists would hold {} entries once merged; the most is {}",
                merged.len(),
                blocklist::MAX_ENTRIES
            ));
        }

        let save = self.storage_problem.is_none();
        let (file, tmp) = (blocklist::file(&name), blocklist::file(&format!("{name}.new")));
        if save {
            std::fs::create_dir_all(blocklist::dir()).map_err(|e| format!("creating {}: {e}", blocklist::dir().display()))?;
            let _ = std::fs::remove_file(&tmp);
            write_new(&tmp, blocklist::render(&name, &info.source, info.notice.as_deref(), &parsed.nets).as_bytes())
                .map_err(|e| format!("writing {}: {e}", tmp.display()))?;
        }

        let mut new = self.cfg.clone();
        let replaced = match new.blocklists.iter_mut().find(|b| b.name == name) {
            Some(b) => {
                *b = info.clone();
                true
            }
            None => {
                new.blocklists.push(info.clone());
                false
            }
        };
        let old = (std::mem::replace(&mut self.lists, lists), std::mem::replace(&mut self.merged, merged));
        let result = self.commit(new);
        // `commit` can fail after the change went through (saving the config).
        if !self.cfg.blocklists.contains(&info) {
            (self.lists, self.merged) = old;
            let _ = self.sync_blocklist();
            let _ = std::fs::remove_file(&tmp);
            return Err(result.unwrap_err());
        }
        self.blocklist_problems.retain(|p| !p.starts_with(&format!("blocklist `{name}` ")));
        if save {
            std::fs::rename(&tmp, &file).map_err(|e| {
                format!("the list is in force, but saving it as {} failed ({e}); it is lost on restart", file.display())
            })?;
        }
        result?;
        log(&format!("blocklist {name}: {} entries from {} ({dropped})", parsed.nets.len(), info.source));
        Ok(format!(
            "blocklist `{name}` {}: {} entries from {}\ndropped: {dropped}\nall blocklists: {} filters",
            if replaced { "updated" } else { "added" },
            parsed.nets.len(),
            info.source,
            self.engine.blocklist_count()
        ))
    }

    fn remove_blocklist(&mut self, name: &str) -> Result<Reply, String> {
        let index = self.cfg.blocklists.iter().position(|b| b.name == name).ok_or_else(|| format!("no blocklist `{name}`"))?;
        let mut new = self.cfg.clone();
        new.blocklists.remove(index);
        let lists: Vec<_> = self.lists.iter().filter(|(n, _)| n != name).cloned().collect();
        let merged = merge_lists(&lists);
        let old = (std::mem::replace(&mut self.lists, lists), std::mem::replace(&mut self.merged, merged));
        let result = self.commit(new);
        if self.cfg.blocklists.iter().any(|b| b.name == name) {
            (self.lists, self.merged) = old;
            let _ = self.sync_blocklist();
            return Err(result.unwrap_err());
        }
        self.blocklist_problems.retain(|p| !p.starts_with(&format!("blocklist `{name}` ")));
        self.fetch_errors.remove(name);
        if self.storage_problem.is_none() {
            let _ = std::fs::remove_file(blocklist::file(name));
        }
        result?;
        log(&format!("blocklist {name} removed"));
        Ok(Reply::Done { message: format!("removed blocklist `{name}`") })
    }

    /// What to download for a list in the config.
    fn job_for(&self, info: &BlocklistInfo, adding: bool, force: bool) -> Result<FetchJob, String> {
        let (urls, format) = match (&info.preset, &info.url) {
            (Some(name), _) => {
                let p = blocklist::preset(name)
                    .ok_or_else(|| format!("blocklist `{}`: this version of Phoswire has no built-in list `{name}`", info.name))?;
                (p.urls.iter().map(|u| u.to_string()).collect(), p.format)
            }
            (None, Some(url)) => (vec![url.clone()], blocklist::Format::Netset),
            (None, None) => return Err(format!("blocklist `{}` was imported from a file, not downloaded", info.name)),
        };
        Ok(FetchJob { info: info.clone(), urls, format, adding, force })
    }

    /// The download `blocklist add` asks for: from `url`, or with none the
    /// built-in list called `name`.
    fn add_job(&self, name: &str, url: Option<String>) -> Result<FetchJob, String> {
        if !blocklist::valid_name(name) {
            return Err(format!("`{name}` is not a usable name: use 1 to 64 letters, digits, `-` and `_`"));
        }
        let info = match url {
            Some(url) => {
                crate::fetch::parse_https(&url)?;
                BlocklistInfo { name: name.into(), source: url.clone(), url: Some(url), ..Default::default() }
            }
            None => {
                let p = blocklist::preset(name).ok_or_else(|| {
                    let known: Vec<_> = blocklist::PRESETS.iter().map(|p| p.name).collect();
                    format!("give a file or --url for `{name}`; built-in lists: {}", known.join(", "))
                })?;
                BlocklistInfo { name: name.into(), source: p.title.into(), preset: Some(p.name.into()), ..Default::default() }
            }
        };
        // An explicit add replaces whatever list had the name, at any size.
        self.job_for(&info, true, true)
    }

    /// The downloads `blocklist update` asks for: one list, or every
    /// downloaded list.
    fn update_jobs(&self, name: Option<&str>, force: bool) -> Result<Vec<FetchJob>, String> {
        match name {
            Some(name) => {
                let info = self.cfg.blocklists.iter().find(|b| b.name == name).ok_or_else(|| format!("no blocklist `{name}`"))?;
                Ok(vec![self.job_for(info, false, force)?])
            }
            None => {
                let jobs: Vec<_> = self
                    .cfg
                    .blocklists
                    .iter()
                    .filter(|b| b.downloaded())
                    .filter_map(|b| self.job_for(b, false, force).ok())
                    .collect();
                if jobs.is_empty() {
                    return Err("no blocklist is downloaded; add one with `phoswire blocklist add spamhaus_drop`".into());
                }
                Ok(jobs)
            }
        }
    }

    /// Downloaded lists whose day is up.
    fn due_jobs(&self, now: u64) -> Vec<FetchJob> {
        if self.stopped || self.cfg.mode == Mode::Disabled {
            return Vec::new();
        }
        self.cfg
            .blocklists
            .iter()
            .filter(|b| b.downloaded() && now >= blocklist::next_check(&b.name, b.updated, b.checked))
            .filter_map(|b| self.job_for(b, false, false).ok())
            .collect()
    }

    /// Why `job` may not be downloaded yet, if it may not.
    fn too_soon(&self, job: &FetchJob, now: u64) -> Option<String> {
        let last = job.urls.iter().filter_map(|u| self.last_fetch.get(u)).max().copied()?;
        let wait = (last + blocklist::MIN_INTERVAL_SECS).checked_sub(now).filter(|&w| w > 0)?;
        Some(format!(
            "blocklist `{}` was downloaded {} min ago; its source is asked at most once an hour, so try again in {} min",
            job.info.name,
            (now - last) / 60,
            wait.div_ceil(60)
        ))
    }

    fn open_fetch_permit(&mut self) -> Result<(), String> {
        let exe = std::env::current_exe().map_err(|e| format!("cannot find this program's path: {e}"))?;
        let app = wfp::app_id(&exe.to_string_lossy())?;
        let specs = wfp::fetch_permit(app, win::own_user_sd()?);
        self.engine.set_fetch_permit(&specs)
    }

    fn close_fetch_permit(&mut self) {
        if let Err(e) = self.engine.set_fetch_permit(&[]) {
            // Not left behind for long: the next download replaces it, and
            // it goes with the rest when the service stops.
            log(&format!("removing the blocklist download permit failed: {e}"));
        }
    }

    /// Puts a finished download in force, or records why it failed. A
    /// failed download leaves the list in force as it was.
    fn finish_fetch(&mut self, job: FetchJob, downloaded: Result<(blocklist::Parsed, Option<String>), String>) -> Result<String, String> {
        let name = job.info.name.clone();
        let now = config::now();
        let existing = self.cfg.blocklists.iter().find(|b| b.name == name).cloned();
        if self.stopped {
            return Err(format!("blocklist `{name}`: the service is stopping"));
        }
        if existing.is_none() && !job.adding {
            return Err(format!("blocklist `{name}` was removed during the download"));
        }
        let result = downloaded.and_then(|(parsed, notice)| {
            if let (Some(old), false) = (&existing, job.force) {
                blocklist::check_update(old.entries, parsed.nets.len()).map_err(|e| {
                    format!("{e}; the list in force stays (`phoswire blocklist update --force {name}` accepts the new copy)")
                })?;
            }
            let info = BlocklistInfo { updated: now, checked: now, entries: parsed.nets.len(), notice, ..job.info.clone() };
            self.install_list(info, &parsed)
        });
        match &result {
            Ok(_) => {
                self.fetch_errors.remove(&name);
            }
            Err(e) => {
                log(&format!("downloading blocklist {name} failed: {e}"));
                // Kept for `status`, which the viewer pipe serves to every
                // signed-in user: a URL typed in may hold an access key.
                let shown = match job.info.url.is_some() {
                    true => job.urls.iter().fold(e.clone(), |e, url| e.replace(url.as_str(), &crate::fetch::redact(url))),
                    false => e.clone(),
                };
                self.fetch_errors.insert(name.clone(), shown);
                // Remember the attempt, so the next one waits an hour.
                if let Some(b) = self.cfg.blocklists.iter_mut().find(|b| b.name == name) {
                    b.checked = now;
                    if self.storage_problem.is_none() {
                        if let Err(e) = self.cfg.save() {
                            log(&format!("saving the config failed: {e}"));
                        }
                    }
                }
            }
        }
        result
    }

    /// Switches paranoid mode. Learned rules for the abused tools are
    /// suspended or brought back, never deleted, so switching is safe to try.
    fn set_paranoid(&mut self, on: bool) -> Result<Reply, String> {
        let mut new = self.cfg.clone();
        new.paranoid = on;
        let affected: Vec<String> = new
            .rules
            .iter()
            .filter(|r| config::suspended(true, r))
            .map(|r| r.subject())
            .collect();
        self.commit(new)?;
        log(&format!("paranoid mode {}", if on { "on" } else { "off" }));
        let mut message = format!("paranoid mode: {}", if on { "on" } else { "off" });
        message.push_str(if on {
            "\nBuilt-in tools attackers often use (PowerShell, rundll32, mshta, certutil, ...) can connect only if \
             allowed by hand, even while learning."
        } else {
            "\nBuilt-in tools attackers often use are treated like any other program again."
        });
        if !affected.is_empty() {
            message.push_str(&format!(
                "\n{} learned rule(s) {}:\n  {}",
                affected.len(),
                if on { "suspended (`phoswire allow <path>` keeps one)" } else { "back in force" },
                affected.join("\n  ")
            ));
        }
        if on {
            message.push_str(
                "\nWarning: Windows services can no longer connect while acting as a signed-in user, so Windows \
                 Update and Microsoft account sign-in may fail. To install updates, switch paranoid mode off for as \
                 long as it takes.",
            );
        }
        Ok(Reply::Done { message })
    }

    fn remove_at(&mut self, index: usize) -> Result<Reply, String> {
        let mut new = self.cfg.clone();
        let rule = new.rules.remove(index);
        self.commit(new)?;
        log(&format!("removed {}", rule.subject()));
        Ok(Reply::Done { message: format!("removed: {}", rule.subject()) })
    }

    /// Services hosted by the process that owns a local port, cached briefly
    /// because one connection burst produces many events.
    fn services_for(&mut self, ev: &NetEvent) -> Vec<String> {
        let key = (ev.protocol, ev.v6, ev.local_port);
        let now = Instant::now();
        if let Some((at, services)) = self.port_cache.get(&key) {
            if now.duration_since(*at) < PORT_CACHE_TTL {
                return services.clone();
            }
        }
        if self.port_cache.len() > 4096 {
            self.port_cache.retain(|_, (at, _)| now.duration_since(*at) < PORT_CACHE_TTL);
        }
        // The lookup happens after the fact, so the port may already belong to
        // someone else; an owner that is not a service host is certainly wrong.
        let services = win::pid_for_port(ev.protocol, ev.v6, ev.local_port)
            .filter(|&pid| win::process_path(pid).is_some_and(|p| win::is_svchost(&p)))
            .and_then(|pid| win::services_by_pid().remove(&pid))
            .unwrap_or_default();
        self.port_cache.insert(key, (now, services.clone()));
        services
    }

    pub fn on_event(&mut self, ev: NetEvent) {
        if ev.allowed {
            self.counters.allow_events += 1;
        } else {
            self.counters.drop_events += 1;
        }
        if ev.allowed && self.engine.is_fetch_permit(ev.filter_id) {
            // Our own download: never something for learning mode to whitelist.
            return;
        }
        if !ev.allowed && self.engine.is_blocklist(ev.filter_id) {
            // Before the checks below: a hit is worth recording even when
            // WFP does not name the program.
            self.counters.blocklist_drops += 1;
            self.record_blocklist_hit(&ev);
            return;
        }
        if ev.loopback {
            return;
        }
        let (Some(layer), Some(app)) = (self.engine.layer(ev.layer_id), ev.app.as_deref()) else {
            self.counters.ignored_events += 1;
            return;
        };
        let path = win::nt_to_dos(app);
        if ev.allowed {
            if self.cfg.mode == Mode::Learning && !layer.is_inbound() && !self.learning_overdue() {
                self.learn_event(&ev, path);
            }
        } else if self.engine.is_default_block(ev.filter_id) {
            self.record_block(&ev, path, layer.is_inbound());
        }
    }

    fn learn_event(&mut self, ev: &NetEvent, path: String) {
        if self.cfg.covers(&path, None) {
            return;
        }
        let mut services = Vec::new();
        if win::is_svchost(&path) {
            services = self.services_for(ev);
            if services.is_empty() {
                let note = format!(
                    "svchost.exe -> {}:{} (protocol {})",
                    ev.remote.map(|a| a.to_string()).unwrap_or_else(|| "?".into()),
                    ev.remote_port,
                    ev.protocol
                );
                self.note_unresolved(note);
                return;
            }
        }
        self.counters.learned_from_events += self.learn(path, services, "net event");
    }

    /// In paranoid mode, leaves a built-in tool attackers often use out of
    /// the whitelist, and says so once per learning session: in `status`, and
    /// in the log, which outlives a restart. The tools paranoid mode finds
    /// on disk are blocked while learning and never get here; this catches
    /// copies elsewhere in the Windows folder, which connected.
    fn hold(&mut self, path: String, how: &str) {
        // Full is practically impossible (each tool in at most a few
        // folders), but must not turn into a log line per connection.
        if self.held.len() >= MAX_UNRESOLVED || self.held.iter().any(|h| config::eq_ignore_case(h, &path)) {
            return;
        }
        log(&format!(
            "held back {path} ({how}): a built-in tool attackers often use, so learning does not whitelist it; \
             `phoswire allow` it if you use it yourself"
        ));
        self.held.push(path);
    }

    fn note_unresolved(&mut self, note: String) {
        if self.unresolved.len() < MAX_UNRESOLVED && !self.unresolved.contains(&note) {
            self.unresolved.push(note);
        }
    }

    /// Ends a learning period whose time is up. If WFP refuses the switch, the
    /// attempt is repeated every `EXPIRE_RETRY` and reported in `status`;
    /// nothing more is learned in the meantime.
    fn expire_learning(&mut self) {
        let now = Instant::now();
        if self.expire_retry.is_some_and(|at| now < at) {
            return;
        }
        let mut new = self.cfg.clone();
        new.mode = Mode::Normal;
        new.learning_since = None;
        new.learning_until = None;
        let result = self.commit(new);
        // `commit` can fail after the switch itself went through (saving).
        let still_learning = self.cfg.mode == Mode::Learning;
        match result {
            Ok(()) => log("learning period over; mode set to normal"),
            Err(e) => {
                // Say it once, not on every retry.
                if self.expire_error.as_deref() != Some(e.as_str()) {
                    log(&format!("ending the learning period: {e}"));
                }
                self.expire_error = Some(e);
            }
        }
        if !still_learning {
            self.expire_error = None;
        }
        self.expire_retry = still_learning.then(|| now + EXPIRE_RETRY);
    }

    /// Housekeeping, called a few times a second.
    pub fn tick(&mut self) {
        if self.stopped {
            return;
        }
        self.check_filters();
        self.refresh_rules();
        self.poll_sockets();
    }

    /// Builds the filters from the whitelist again and installs them if the
    /// result differs from what is in place: a program under a version
    /// pattern was updated, or a rule that could not be resolved last time
    /// now can be. Runs every `RULE_REFRESH`, and after a whitelisted
    /// program was blocked, as soon as `REFRESH_MIN` allows.
    fn refresh_rules(&mut self) {
        let since = self.refreshed.elapsed();
        if since < RULE_REFRESH && !(self.refresh_due && since >= REFRESH_MIN) {
            return;
        }
        self.refreshed = Instant::now();
        self.refresh_due = false;
        let (specs, warnings) = wfp::build_policy(&self.cfg);
        if self.engine.is_current(&specs) {
            self.refresh_failed = false;
            return;
        }
        match self.install(&specs, warnings) {
            Ok(()) => {
                log("whitelisted programs changed on disk; filters updated");
                self.refresh_failed = false;
            }
            Err(e) => {
                if !self.refresh_failed {
                    log(&format!("whitelisted programs changed on disk, but updating the filters failed: {e}"));
                }
                self.refresh_failed = true;
            }
        }
    }

    /// Reinstalls the filters if something else removed any of them from the
    /// engine; until that works, `status` reports them as missing.
    fn check_filters(&mut self) {
        if self.filters_checked.elapsed() < FILTER_CHECK {
            return;
        }
        self.filters_checked = Instant::now();
        self.check_blocklist_filters();
        let missing = self.engine.missing_filters();
        if missing == 0 {
            self.repair_failed = false;
            return;
        }
        match self.reapply() {
            Ok(()) => {
                log(&format!("{missing} filter(s) had been removed from the filter engine; reinstalled"));
                self.repair_failed = false;
            }
            Err(e) => {
                if !self.repair_failed {
                    log(&format!("{missing} filter(s) are missing from the filter engine and reinstalling failed: {e}"));
                }
                self.repair_failed = true;
            }
        }
    }

    /// Retries blocklist filters that could not be installed, and reinstalls
    /// them if something removed them from the engine.
    fn check_blocklist_filters(&mut self) {
        let had_error = self.blocklist_error.is_some();
        if had_error {
            if self.sync_blocklist().is_ok() {
                log("blocklist filters installed after an earlier failure");
            }
            return;
        }
        if self.engine.blocklist_count() == 0 || !self.engine.blocklist_missing() {
            return;
        }
        match self.engine.reinstall_blocklist() {
            Ok(()) => log("blocklist filters had been removed from the filter engine; reinstalled"),
            Err(e) => {
                log(&format!("blocklist filters are missing from the filter engine and reinstalling failed: {e}"));
                self.blocklist_error = Some(e);
            }
        }
    }

    /// Learning's second source: whitelist every process that currently holds
    /// a connection to another machine. Does nothing outside learning.
    fn poll_sockets(&mut self) {
        if self.cfg.mode != Mode::Learning {
            return;
        }
        if self.learning_overdue() {
            self.expire_learning();
            return;
        }
        // Forget handled processes now and then so a reused pid is not skipped forever.
        if self.polled_reset.elapsed() > Duration::from_secs(60) {
            self.polled.clear();
            self.polled_reset = Instant::now();
        }
        let mut by_pid: Option<HashMap<u32, Vec<String>>> = None;
        for pid in win::network_pids() {
            // The service itself holds a socket while it downloads a
            // blocklist; that must not whitelist phoswire.exe.
            if pid == std::process::id() || !self.polled.insert(pid) {
                continue;
            }
            let Some(path) = win::process_path(pid) else { continue };
            if self.cfg.covers(&path, None) {
                continue;
            }
            let mut services = Vec::new();
            if win::is_svchost(&path) {
                services = by_pid.get_or_insert_with(win::services_by_pid).get(&pid).cloned().unwrap_or_default();
                if services.is_empty() {
                    continue;
                }
            }
            self.counters.learned_from_sockets += self.learn(path, services, "open socket");
        }
    }

    /// Whitelists `path` (or, for a shared service host, each of `services`)
    /// and returns how many rules were added.
    fn learn(&mut self, path: String, services: Vec<String>, how: &str) -> u64 {
        // Checked first, and cheaply: these connect over and over while
        // learning, and none of them is to be whitelisted.
        if self.cfg.paranoid && config::abused_tool(&path) {
            self.hold(path, how);
            return 0;
        }
        // A rule that cannot be turned into a filter (a mapped drive only the
        // user's session can see, say) would sit in the whitelist doing
        // nothing but raising a warning on every reload.
        if let Err(e) = wfp::app_id(&path) {
            self.note_unresolved(format!("{path} ({e})"));
            return 0;
        }
        let mut new = self.cfg.clone();
        let mut added = Vec::new();
        if services.is_empty() {
            // svchost.exe hosts most of Windows; trusting the whole binary
            // would defeat zero trust, so it is only ever learned per service.
            if !win::is_svchost(&path) {
                let target = versioned(&path).unwrap_or(path);
                if new.add(target.clone(), None, false, Source::Learned) {
                    added.push(target);
                }
            }
        } else {
            for service in services {
                if new.add(path.clone(), Some(service.clone()), false, Source::Learned) {
                    added.push(format!("{path} [service: {service}]"));
                }
            }
        }
        if added.is_empty() {
            return 0;
        }
        match self.commit(new) {
            Ok(()) => {
                added.iter().for_each(|a| log(&format!("learned {a} ({how})")));
                added.len() as u64
            }
            Err(e) => {
                log(&format!("learning {added:?} failed: {e}"));
                0
            }
        }
    }

    /// Records a connection a blocklist stopped, and logs the first attempt
    /// by each program at each address: this is about the strongest sign of
    /// an infection Phoswire can see, and worth more than the block itself.
    fn record_blocklist_hit(&mut self, ev: &NetEvent) {
        let mut subject = ev.app.as_deref().map(win::nt_to_dos).unwrap_or_else(|| "?".into());
        if win::is_svchost(&subject) {
            let services = self.services_for(ev);
            if !services.is_empty() {
                subject = format!("{subject} [service: {}]", services.join(", "));
            }
        }
        let remote = match ev.remote {
            Some(addr) => format!("{}", std::net::SocketAddr::new(addr, ev.remote_port)),
            None => "?".into(),
        };
        let key = format!("{}|{}", subject.to_lowercase(), ev.remote.map(|a| a.to_string()).unwrap_or_default());
        let now = config::now();
        if let Some(hit) = self.blocklist_hits.get_mut(&key) {
            hit.count += 1;
            hit.last = now;
            hit.remote = remote;
            return;
        }
        let lists: Vec<String> = match ev.remote {
            Some(addr) => self
                .lists
                .iter()
                .filter(|(_, nets)| nets.iter().any(|n| n.contains(addr)))
                .map(|(name, _)| name.clone())
                .collect(),
            None => Vec::new(),
        };
        log(&format!(
            "BLOCKLIST: {subject} tried to reach {remote} ({}, listed in {})",
            protocol_name(ev.protocol),
            if lists.is_empty() { "?".into() } else { lists.join(", ") }
        ));
        if self.blocklist_hits.len() >= MAX_BLOCKED {
            if let Some(oldest) = self.blocklist_hits.iter().min_by_key(|(_, h)| h.last).map(|(k, _)| k.clone()) {
                self.blocklist_hits.remove(&oldest);
            }
        }
        self.blocklist_hits.insert(
            key,
            BlocklistHit { path: subject, remote, protocol: ev.protocol, lists, count: 1, first: now, last: now },
        );
    }

    fn record_block(&mut self, ev: &NetEvent, path: String, inbound: bool) {
        let svchost = win::is_svchost(&path);
        // Acting as a user hides the service from the filters, so a rule for
        // the service is not one that should have let this through.
        let as_user = svchost && ev.as_user;
        let services = if svchost { self.services_for(ev) } else { Vec::new() };
        let rules: Vec<&config::Rule> = match services.is_empty() || as_user {
            true => self.cfg.covering(&path, None).collect(),
            false => services.iter().flat_map(|s| self.cfg.covering(&path, Some(s.as_str()))).collect(),
        };
        // Whitelisted, but only for the local network, and this address is
        // outside it: the rule doing its job. Rules without inbound access
        // never let an inbound connection through, whatever the address.
        let for_this: Vec<_> = rules.iter().filter(|r| !inbound || r.inbound).collect();
        // While learning, the kernel is held to the local network before it
        // has a rule, as its rule will hold it (see `wfp::build_policy`).
        let local_by_default = for_this.is_empty()
            && !inbound
            && self.cfg.mode == Mode::Learning
            && path.eq_ignore_ascii_case(config::SYSTEM_APP);
        let local_only = (local_by_default || (!for_this.is_empty() && for_this.iter().all(|r| r.local_only())))
            && ev.remote.is_some_and(|addr| !wfp::is_local(addr));
        // A whitelisted program blocked anyway: its file was most likely
        // replaced by a new version, or missing when the filters were made.
        if !rules.is_empty() && !inbound && !local_only {
            self.refresh_due = true;
        }
        let mut subject = path;
        if !services.is_empty() {
            subject = format!("{subject} [service: {}]", services.join(", "));
        }
        let remote = match ev.remote {
            Some(addr) => format!("{addr}:{}", ev.remote_port),
            None => "?".into(),
        };
        let key = format!("{}|{inbound}|{as_user}", subject.to_ascii_lowercase());
        let now = config::now();
        if let Some(entry) = self.blocked.get_mut(&key) {
            entry.seen(remote, ev.protocol, now);
            entry.local_only = local_only;
            return;
        }
        if self.blocked.len() >= MAX_BLOCKED {
            if let Some(oldest) = self.blocked.iter().min_by_key(|(_, b)| b.last).map(|(k, _)| k.clone()) {
                self.blocked.remove(&oldest);
            }
        }
        self.blocked.insert(
            key,
            Blocked {
                path: subject,
                inbound,
                protocol: ev.protocol,
                remotes: vec![remote.clone()],
                remote,
                count: 1,
                last: now,
                local_only,
                as_user,
            },
        );
    }
}

/// One download run at a time, whoever starts it.
static FETCHING: Mutex<()> = Mutex::new(());

/// Downloads `jobs` and puts each list in force, returning one result per
/// job in order. The core is locked only to open and close the download
/// permit and to install the results, never while waiting on the network,
/// so filtering, net events and the control pipe carry on meanwhile.
///
/// With `wait` false (a request on the control pipe), a run already under
/// way is not waited for: the pipe serves one client at a time, and would
/// be closed to every other client meanwhile.
fn run_fetch(core: &Mutex<Core>, jobs: Vec<FetchJob>, wait: bool) -> Vec<Result<String, String>> {
    let _one = match FETCHING.try_lock() {
        Ok(one) => one,
        Err(TryLockError::Poisoned(e)) => e.into_inner(),
        Err(TryLockError::WouldBlock) if wait => FETCHING.lock().unwrap_or_else(|e| e.into_inner()),
        Err(TryLockError::WouldBlock) => {
            let why = format!(
                "another download is running (each list gets at most {} s); try again shortly",
                crate::fetch::TIME_LIMIT.as_secs()
            );
            return jobs.iter().map(|job| Err(format!("blocklist `{}`: {why}", job.info.name))).collect();
        }
    };
    let mut results: Vec<Option<Result<String, String>>> = (0..jobs.len()).map(|_| None).collect();
    let mut todo = Vec::new();
    {
        let mut c = core.lock().unwrap();
        let now = config::now();
        // Checked again here: a scheduled run may have just done one of these.
        for (i, job) in jobs.into_iter().enumerate() {
            match c.too_soon(&job, now) {
                Some(why) => results[i] = Some(Err(why)),
                None => {
                    for url in &job.urls {
                        c.last_fetch.insert(url.clone(), now);
                    }
                    todo.push((i, job));
                }
            }
        }
        if !todo.is_empty() {
            if let Err(e) = c.open_fetch_permit() {
                let e = format!("cannot open the firewall for the download: {e}");
                for (i, job) in todo.drain(..) {
                    results[i] = Some(c.finish_fetch(job, Err(e.clone())));
                }
            }
        }
    }
    let downloads: Vec<_> = todo.iter().map(|(_, job)| download(job)).collect();
    if !todo.is_empty() {
        let mut c = core.lock().unwrap();
        c.close_fetch_permit();
        for ((i, job), downloaded) in todo.into_iter().zip(downloads) {
            results[i] = Some(c.finish_fetch(job, downloaded));
        }
    }
    results.into_iter().map(|r| r.unwrap_or_else(|| Err("not attempted".into()))).collect()
}

/// Fetches every URL of a job and reads them as one list, with the notice
/// that came with the data.
fn download(job: &FetchJob) -> Result<(blocklist::Parsed, Option<String>), String> {
    let mut text = String::new();
    let mut notice = None;
    for url in &job.urls {
        let body = crate::fetch::get(url, blocklist::MAX_DOWNLOAD)?;
        let body = String::from_utf8_lossy(&body);
        match job.format {
            blocklist::Format::Netset => text.push_str(&body),
            blocklist::Format::SpamhausJson => {
                let (nets, n) = blocklist::spamhaus_json(&body).map_err(|e| format!("{url}: {e}"))?;
                text.push_str(&nets);
                notice.get_or_insert(n);
            }
        }
        text.push('\n');
    }
    Ok((blocklist::parse(&text), notice))
}

/// One reply for several download results.
fn fetch_reply(results: Vec<Result<String, String>>) -> Reply {
    let failed = results.iter().all(|r| r.is_err());
    let message = results.into_iter().map(|r| r.unwrap_or_else(|e| format!("failed: {e}"))).collect::<Vec<_>>().join("\n");
    if failed {
        Reply::Error { message }
    } else {
        Reply::Done { message }
    }
}

/// Answers a request from either pipe. Listing connections opens every
/// process that has one, which is slow next to everything else, so it is
/// done on a copy of the rules rather than while holding up net events.
/// Downloads are likewise done without holding the lock.
fn answer(core: &Mutex<Core>, req: Request) -> Reply {
    match req {
        Request::BlocklistAdd { name, path: None, url } => {
            let job = core.lock().unwrap().add_job(&name, url);
            match job {
                Ok(job) => fetch_reply(run_fetch(core, vec![job], false)),
                Err(message) => Reply::Error { message },
            }
        }
        Request::BlocklistUpdate { name, force } => {
            let jobs = core.lock().unwrap().update_jobs(name.as_deref(), force);
            match jobs {
                Ok(jobs) => fetch_reply(run_fetch(core, jobs, false)),
                Err(message) => Reply::Error { message },
            }
        }
        Request::Connections => {
            let (mode, paranoid, rules) = {
                let core = core.lock().unwrap();
                let rules: Vec<_> = core.cfg.active_rules().cloned().collect();
                (core.cfg.mode, core.cfg.paranoid, rules)
            };
            Reply::Connections { mode, paranoid, apps: conns::collect(&rules) }
        }
        req => core.lock().unwrap().handle(req),
    }
}

/// Runs the firewall until `stop` fires (or forever if its sender is kept
/// alive). `ready` is called once the filters are in place.
pub fn run(stop: Receiver<()>, ready: impl FnOnce()) -> Result<(), String> {
    let (core, events) = Core::start()?;
    ready();
    let core = Arc::new(Mutex::new(core));

    let c = core.clone();
    std::thread::spawn(move || {
        for ev in events {
            c.lock().unwrap().on_event(ev);
        }
    });
    let c = core.clone();
    std::thread::spawn(move || {
        // `serve` only returns when the pipe cannot be created, typically
        // because another program holds the name. Keep trying: the name is
        // ours again the moment that program exits.
        let mut reported = false;
        loop {
            if let Err(e) = ipc::serve(|req| answer(&c, req)) {
                if !reported {
                    log(&format!("control pipe unavailable ({e}); the firewall keeps running, retrying"));
                    reported = true;
                }
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    });
    let c = core.clone();
    std::thread::spawn(move || {
        // The read-only pipe for the tray window, on a thread of its own so
        // that a viewer can never hold up the control pipe.
        let mut reported = false;
        loop {
            if let Err(e) = ipc::serve_view(|req| answer(&c, req)) {
                if !reported {
                    log(&format!("viewer pipe unavailable ({e}); the firewall keeps running, retrying"));
                    reported = true;
                }
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    });

    let c = core.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(SOCKET_POLL);
        c.lock().unwrap().tick();
    });

    let c = core.clone();
    std::thread::spawn(move || {
        // Give the network time to come up after boot before the first try.
        std::thread::sleep(FETCH_START_DELAY);
        loop {
            let jobs = c.lock().unwrap().due_jobs(config::now());
            if !jobs.is_empty() {
                // Successes and failures are logged as they are installed.
                run_fetch(&c, jobs, true);
            }
            std::thread::sleep(FETCH_POLL);
        }
    });

    let _ = stop.recv();
    core.lock().unwrap().shutdown();
    log("stopped");
    Ok(())
}

// ---------------------------------------------------------------------------
// Windows service plumbing
// ---------------------------------------------------------------------------

define_windows_service!(ffi_service_main, service_main);

/// Entry point when launched by the service control manager.
pub fn dispatch() -> Result<(), String> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(|e| e.to_string())
}

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = service_body() {
        log(&format!("service failed: {e}"));
    }
}

fn service_body() -> Result<(), String> {
    let (stop_tx, stop_rx) = mpsc::channel();
    let handle = service_control_handler::register(SERVICE_NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = stop_tx.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })
    .map_err(|e| e.to_string())?;

    let status = |state, exit| {
        let (starting, running) = (state == ServiceState::StartPending, state == ServiceState::Running);
        ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(exit),
            checkpoint: u32::from(starting),
            wait_hint: if starting { START_TIMEOUT } else { Duration::default() },
            process_id: None,
        }
    };
    // "Running" is a promise that the machine is being filtered, so it is
    // only reported once the filters are in place; `install` and `start`
    // wait for it, and a service that fails before that is seen to fail.
    handle.set_service_status(status(ServiceState::StartPending, 0)).map_err(|e| e.to_string())?;
    let result = run(stop_rx, || {
        let _ = handle.set_service_status(status(ServiceState::Running, 0));
    });
    let exit = if result.is_ok() { 0 } else { 1 };
    let _ = handle.set_service_status(status(ServiceState::Stopped, exit));
    result
}

fn installed_exe() -> PathBuf {
    PathBuf::from(win::program_files()).join("Phoswire").join("phoswire.exe")
}

fn manager(access: ServiceManagerAccess) -> Result<ServiceManager, String> {
    ServiceManager::local_computer(None::<&str>, access).map_err(|e| {
        format!("cannot open the service manager ({}); use an elevated prompt", describe(&e))
    })
}

fn describe(e: &windows_service::Error) -> String {
    match e {
        windows_service::Error::Winapi(io) => io.to_string(),
        other => other.to_string(),
    }
}

fn wait_stopped(service: &windows_service::service::Service) -> Result<(), String> {
    for _ in 0..100 {
        match service.query_status() {
            Ok(s) if s.current_state == ServiceState::Stopped => return Ok(()),
            Ok(_) => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => return Err(describe(&e)),
        }
    }
    Err("the service did not stop in time".into())
}

/// Waits until the service reports that its filters are in place.
fn wait_running(service: &windows_service::service::Service) -> Result<(), String> {
    let log = Config::dir().join("phoswire.log");
    let deadline = Instant::now() + START_TIMEOUT;
    while Instant::now() < deadline {
        match service.query_status() {
            Ok(s) if s.current_state == ServiceState::Running => return Ok(()),
            Ok(s) if s.current_state == ServiceState::Stopped => {
                return Err(format!(
                    "the service stopped while starting, so this computer is NOT being filtered; see {}",
                    log.display()
                ))
            }
            Ok(_) => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => return Err(describe(&e)),
        }
    }
    Err(format!(
        "the service has not finished starting, so this computer may not be filtered yet; see {}",
        log.display()
    ))
}

/// Copies the binary into Program Files (so the service never runs from a
/// user-writable folder), registers the service and starts it.
///
/// With `learning`, a machine that has no configuration yet starts out in
/// learning mode, reverting to normal after `hours` if given; an existing
/// configuration is never touched.
pub fn install(learning: bool, hours: Option<u32>) -> Result<String, String> {
    let scm = manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
    let access = ServiceAccess::QUERY_STATUS
        | ServiceAccess::START
        | ServiceAccess::STOP
        | ServiceAccess::CHANGE_CONFIG;
    let existing = scm.open_service(SERVICE_NAME, access).ok();
    if let Some(service) = &existing {
        let _ = service.stop();
        wait_stopped(service)?;
    }

    // Lock the data directory down before anything is written to it.
    Config::secure_dir()?.iter().for_each(|note| eprintln!("warning: {note}"));
    if learning && !Config::file().exists() {
        let now = config::now();
        let cfg = Config {
            mode: Mode::Learning,
            learning_since: Some(now),
            learning_until: hours.map(|h| now + u64::from(h) * 3600),
            ..Config::default()
        };
        cfg.save().map_err(|e| format!("writing the initial configuration: {e}"))?;
    }

    let target = installed_exe();
    let current = std::env::current_exe().map_err(|e| e.to_string())?;
    if !same_file(&current, &target) {
        std::fs::create_dir_all(target.parent().unwrap()).map_err(|e| format!("creating {}: {e}", target.display()))?;
        std::fs::copy(&current, &target).map_err(|e| format!("copying to {}: {e}", target.display()))?;
    }

    let service = match existing {
        Some(service) => service,
        None => {
            let info = ServiceInfo {
                name: SERVICE_NAME.into(),
                display_name: "Phoswire Firewall".into(),
                service_type: ServiceType::OWN_PROCESS,
                start_type: ServiceStartType::AutoStart,
                error_control: ServiceErrorControl::Normal,
                executable_path: target.clone(),
                launch_arguments: vec!["service".into()],
                dependencies: vec![ServiceDependency::Service("BFE".into())],
                account_name: None, // LocalSystem
                account_password: None,
            };
            let service = scm.create_service(&info, access).map_err(|e| describe(&e))?;
            let _ = service.set_description("Zero-trust application firewall layered on the Windows Filtering Platform.");
            service
        }
    };
    // The filters live only as long as the process does, so a service that
    // dies must come straight back rather than leave the machine unfiltered.
    let restart = |secs| ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(secs) };
    let recovery = service
        .update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 3600)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![restart(1), restart(5), restart(30)]),
        })
        .and_then(|()| service.set_failure_actions_on_non_crash_failures(true));
    service.start::<&str>(&[]).map_err(|e| format!("installed, but starting failed: {}", describe(&e)))?;
    wait_running(&service).map_err(|e| format!("installed, but {e}"))?;
    Ok(match recovery {
        Ok(()) => format!("installed and started ({})", target.display()),
        Err(e) => format!(
            "installed and started ({}), but automatic restart after a crash could not be configured: {}",
            target.display(),
            describe(&e)
        ),
    })
}

fn same_file(a: &std::path::Path, b: &std::path::Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

pub fn uninstall() -> Result<String, String> {
    let scm = manager(ServiceManagerAccess::CONNECT)?;
    let service = scm
        .open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE)
        .map_err(|e| format!("cannot open the service: {}", describe(&e)))?;
    let _ = service.stop();
    wait_stopped(&service)?;
    service.delete().map_err(|e| describe(&e))?;
    let target = installed_exe();
    let current = std::env::current_exe().unwrap_or_default();
    if !same_file(&current, &target) {
        let _ = std::fs::remove_file(&target);
        let _ = std::fs::remove_dir(target.parent().unwrap());
    }
    Ok(format!("uninstalled; the whitelist is kept in {}", Config::dir().display()))
}

/// Whether the service is running (or on its way up), asked of the service
/// manager; needs no administrator rights. `None` if it is not installed or
/// cannot be asked.
pub fn running() -> Option<bool> {
    let scm = manager(ServiceManagerAccess::CONNECT).ok()?;
    let service = scm.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS).ok()?;
    let state = service.query_status().ok()?.current_state;
    Some(matches!(state, ServiceState::Running | ServiceState::StartPending | ServiceState::ContinuePending))
}

pub fn start() -> Result<String, String> {
    let scm = manager(ServiceManagerAccess::CONNECT)?;
    let service = scm
        .open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::START)
        .map_err(|e| format!("cannot open the service: {}", describe(&e)))?;
    service.start::<&str>(&[]).map_err(|e| describe(&e))?;
    wait_running(&service)?;
    Ok("started".into())
}

pub fn stop() -> Result<String, String> {
    let scm = manager(ServiceManagerAccess::CONNECT)?;
    let service = scm
        .open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP)
        .map_err(|e| format!("cannot open the service: {}", describe(&e)))?;
    service.stop().map_err(|e| describe(&e))?;
    wait_stopped(&service)?;
    Ok("stopped; Phoswire filters are removed and only Windows Firewall applies".into())
}

#[cfg(test)]
mod dns_tests {
    use super::*;

    #[test]
    fn a_name_lookup_program_without_a_rule_is_pointed_out() {
        let blocker = LocalDns { path: r"C:\Program Files\Blocker\blocker.exe".into(), service: None };
        let shared = LocalDns { path: win::system_svchost(), service: Some("SharedAccess".into()) };
        let programs = [blocker.clone(), shared.clone()];
        let mut cfg = Config::default();
        assert_eq!(blocked_dns(&cfg, &[]), None);
        assert_eq!(blocked_dns(&cfg, &programs), Some(&blocker));
        for mode in [Mode::Learning, Mode::Disabled] {
            assert_eq!(blocked_dns(&Config { mode, ..cfg.clone() }, &programs), None);
        }
        // As WFP and the learner write it, whatever the case.
        cfg.add(blocker.path.to_lowercase(), None, false, Source::Learned);
        assert_eq!(blocked_dns(&cfg, &programs), Some(&shared));
        // A rule for another service of the shared host does not count.
        cfg.add(shared.path.clone(), Some("BITS".into()), false, Source::Learned);
        assert_eq!(blocked_dns(&cfg, &programs), Some(&shared));
        cfg.add(shared.path.clone(), shared.service.clone(), false, Source::Manual);
        assert_eq!(blocked_dns(&cfg, &programs), None);
    }

    #[test]
    fn the_command_to_allow_it_can_be_pasted() {
        let mut dns = LocalDns { path: r"C:\Program Files\Blocker\blocker.exe".into(), service: None };
        assert_eq!(dns.allow_command(), r#"phoswire allow "C:\Program Files\Blocker\blocker.exe""#);
        dns.service = Some("SharedAccess".into());
        assert!(dns.allow_command().ends_with(r#"blocker.exe" --service SharedAccess"#));
    }
}
