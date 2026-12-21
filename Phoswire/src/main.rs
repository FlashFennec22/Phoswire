//! Phoswire: a light zero-trust application firewall for Windows.

use std::net::SocketAddr;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use phoswire::config::{self, Mode, Scope, Source};
use phoswire::ipc::{self, Reply, Request};
use phoswire::{blocklist, service, win};

#[derive(Parser)]
#[command(name = "phoswire", version, about = "Zero-trust application firewall that works alongside Windows Firewall")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Install and start the Phoswire service (elevated)
    Install {
        /// On a machine with no configuration yet, start in learning mode
        #[arg(long)]
        learning: bool,
        /// With --learning: switch to normal by itself after this many hours
        #[arg(long, requires = "learning", value_parser = clap::value_parser!(u32).range(1..))]
        hours: Option<u32>,
    },
    /// Stop and remove the service (elevated)
    Uninstall,
    /// Start the installed service
    Start,
    /// Stop the service; its filters are removed
    Stop,
    /// Show mode, rule count and any problems
    Status,
    /// Switch mode: normal (block unless whitelisted), learning, or disabled
    Mode {
        mode: Mode,
        /// Learning only: switch back to normal by itself after this many hours
        #[arg(long)]
        hours: Option<u32>,
    },
    /// Whitelist an executable (or `System` for the kernel)
    Allow {
        path: String,
        /// Limit the rule to one Windows service hosted by the executable
        #[arg(long)]
        service: Option<String>,
        /// Also accept unsolicited inbound connections
        #[arg(long)]
        inbound: bool,
        /// Withdraw inbound access from a rule that has it
        #[arg(long, conflicts_with = "inbound")]
        outbound_only: bool,
        /// For a program in a versioned folder (`...\4.18.26080.4-0\app.exe`),
        /// allow only this version instead of every version
        #[arg(long)]
        exact: bool,
        /// Allow only addresses on the local network (the default for `System`)
        #[arg(long)]
        local: bool,
        /// Allow any address, lifting the local-network limit (`System`'s default)
        #[arg(long, conflicts_with = "local")]
        anywhere: bool,
    },
    /// Remove a rule by path or by its number from `list` (for a file whose
    /// name is a number, write it as a path: `.\3`)
    Remove {
        target: String,
        #[arg(long)]
        service: Option<String>,
    },
    /// List the whitelist
    List,
    /// Show apps Phoswire has blocked since the service started
    Blocked {
        /// Forget the recorded entries
        #[arg(long)]
        clear: bool,
    },
    /// Show the open TCP connections of whitelisted apps
    Connections,
    /// Manage IP blocklists: addresses no program may connect to, whitelisted or not
    Blocklist {
        #[command(subcommand)]
        action: BlocklistCommand,
    },
    /// Paranoid mode, `on` or `off`: built-in tools attackers often use
    /// (PowerShell, rundll32, mshta, certutil, ...) connect only if allowed by
    /// hand, even while learning. Learned rules for them are suspended, not deleted.
    Paranoid {
        #[arg(value_parser = clap::builder::BoolishValueParser::new(), action = clap::ArgAction::Set)]
        on: bool,
    },
    /// Windows services acting as a signed-in user, `on`, `off` or `default`:
    /// lets svchost.exe reach TCP ports 80 and 443 on a user's behalf, as
    /// Windows Update, BITS and Microsoft account sign-in do. By default on,
    /// and off in paranoid mode.
    UserServices { setting: Setting },
    /// Run the firewall in this console instead of as a service (elevated; for testing)
    Run,
    /// Service entry point, used by the service control manager
    #[command(hide = true)]
    Service,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum Setting {
    On,
    Off,
    Default,
}

impl Setting {
    fn choice(self) -> Option<bool> {
        match self {
            Setting::On => Some(true),
            Setting::Off => Some(false),
            Setting::Default => None,
        }
    }
}

#[derive(Subcommand)]
enum BlocklistCommand {
    /// Add a list, or replace the list of that name. `add spamhaus_drop` with
    /// nothing else downloads the Spamhaus DROP list and keeps it up to date.
    /// A file (or --url) holds addresses and CIDRs, one per line, as in
    /// FireHOL .netset/.ipset. Private and reserved ranges are dropped.
    Add {
        /// Letters, digits, `-` and `_`; built in: spamhaus_drop
        name: String,
        /// Import this file once
        file: Option<String>,
        /// Download from this https:// URL now and once a day
        #[arg(long, conflicts_with = "file")]
        url: Option<String>,
    },
    /// Download the downloaded lists now (at most once an hour each)
    Update {
        /// Only this list
        name: Option<String>,
        /// Accept a copy less than half or more than three times the size of the list in force
        #[arg(long)]
        force: bool,
    },
    /// Remove a list
    Remove { name: String },
    /// Show the imported lists
    List,
    /// Show connections a blocklist stopped since the service started
    Hits {
        /// Forget the recorded hits
        #[arg(long)]
        clear: bool,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(command: Command) -> Result<(), String> {
    let request = match command {
        Command::Install { learning, hours } => return service::install(learning, hours).map(|m| println!("{m}")),
        Command::Uninstall => return service::uninstall().map(|m| println!("{m}")),
        Command::Start => return service::start().map(|m| println!("{m}")),
        Command::Stop => return service::stop().map(|m| println!("{m}")),
        Command::Service => return service::dispatch(),
        Command::Run => {
            println!("Phoswire running in the foreground; press Ctrl+C to stop and remove its filters.");
            // Keep the sender alive so the firewall runs until the process is killed.
            let (_keep, stop) = std::sync::mpsc::channel();
            return service::run(stop, || println!("Filters are in place."));
        }
        Command::Status => Request::Status,
        Command::Mode { mode, hours } => Request::SetMode { mode, hours },
        Command::Paranoid { on } => Request::SetParanoid { on },
        Command::UserServices { setting } => Request::SetUserServices { on: setting.choice() },
        Command::Allow { path, service, inbound, outbound_only, exact, local, anywhere } => {
            let path = win::resolve_path(&path)?;
            if config::abused_tool(&path) {
                println!(
                    "note: {} comes with Windows and is one of the tools attackers use most to download and run \
                     code. Whitelisting it lets anything that runs it connect too.",
                    path.rsplit('\\').next().unwrap_or(&path)
                );
            }
            let scope = match (local, anywhere) {
                (true, _) => Some(Scope::Local),
                (_, true) => Some(Scope::Any),
                _ => None,
            };
            Request::Allow { path, service, inbound, outbound_only, exact, scope }
        }
        Command::Remove { target, service } => match target.parse::<usize>() {
            Ok(index) if service.is_none() => Request::RemoveIndex { index },
            _ => Request::Remove { path: win::resolve_path(&target).unwrap_or(target), service },
        },
        Command::List => Request::List,
        Command::Blocked { clear: true } => Request::ClearBlocked,
        Command::Blocked { clear: false } => Request::Blocked,
        Command::Connections => Request::Connections,
        Command::Blocklist { action } => match action {
            // The service reads the file, so it needs a full path it can see:
            // not one on a drive mapped only in this session.
            BlocklistCommand::Add { name, file, url } => {
                let path = file.map(|f| win::resolve_path(&f)).transpose()?;
                if path.is_none() {
                    println!("Downloading; this can take a few seconds...");
                }
                Request::BlocklistAdd { name, path, url }
            }
            BlocklistCommand::Update { name, force } => Request::BlocklistUpdate { name, force },
            BlocklistCommand::Remove { name } => Request::BlocklistRemove { name },
            BlocklistCommand::List => Request::Blocklists,
            BlocklistCommand::Hits { clear: true } => Request::ClearBlocklistHits,
            BlocklistCommand::Hits { clear: false } => Request::BlocklistHits,
        },
    };
    print_reply(ipc::request(&request)?)
}

fn age(then: u64) -> String {
    let secs = config::now().saturating_sub(then);
    match secs {
        0..=59 => format!("{secs}s ago"),
        60..=3599 => format!("{}m ago", secs / 60),
        3600..=86_399 => format!("{}h ago", secs / 3600),
        _ => format!("{}d ago", secs / 86_400),
    }
}

fn protocol_name(p: u8) -> String {
    match p {
        1 => "ICMP".into(),
        6 => "TCP".into(),
        17 => "UDP".into(),
        58 => "ICMPv6".into(),
        other => format!("proto {other}"),
    }
}

fn print_reply(reply: Reply) -> Result<(), String> {
    match reply {
        Reply::Error { message } => return Err(message),
        Reply::Done { message } => println!("{message}"),
        Reply::Status(s) => {
            println!("Phoswire {}", s.version);
            println!("  mode:    {}", s.mode);
            println!("  rules:   {}", s.rules);
            println!("  filters: {}", s.filters);
            if s.blocklists > 0 {
                println!(
                    "  blocklists: {} ({} filters, {} connections stopped)",
                    s.blocklists, s.blocklist_filters, s.counters.blocklist_drops
                );
            }
            match s.mode {
                Mode::Learning => {
                    println!("  Outbound traffic is open and being learned; switch back with `phoswire mode normal`.");
                    if let Some(since) = s.learning_since {
                        println!("  Learning since {}.", age(since));
                    }
                    match s.learning_until {
                        Some(until) => {
                            let mins = until.saturating_sub(config::now()) / 60;
                            println!("  Reverts to normal in {}h {}m.", mins / 60, mins % 60);
                        }
                        None => println!("  No end time set; `phoswire mode learning --hours N` sets one."),
                    }
                }
                Mode::Disabled => println!("  Phoswire is not filtering; only Windows Firewall applies."),
                Mode::Normal => {}
            }
            if s.paranoid {
                println!("  paranoid: on; built-in tools attackers often use connect only if allowed by hand");
                if s.suspended > 0 {
                    println!("  {} learned rule(s) for such tools suspended; `phoswire list` shows them", s.suspended);
                }
            }
            match s.user_services {
                Some(true) => println!("  services acting as a signed-in user: allowed (TCP 80 and 443)"),
                Some(false) => {
                    println!(
                        "  services acting as a signed-in user: blocked{}",
                        if s.user_services_held { " (paranoid mode's default)" } else { "" }
                    );
                    println!("  Windows Update may fail; `phoswire user-services on` allows them.");
                }
                None => {}
            }
            let c = &s.counters;
            println!(
                "  events:  {} allowed, {} dropped, {} ignored",
                c.allow_events, c.drop_events, c.ignored_events
            );
            println!(
                "  learned: {} from events, {} from open sockets",
                c.learned_from_events, c.learned_from_sockets
            );
            for w in &s.warnings {
                println!("  warning: {w}");
            }
            if !s.unresolved.is_empty() {
                println!("  seen while learning but not whitelisted (could not be identified):");
                for u in &s.unresolved {
                    println!("    {u}");
                }
            }
            if !s.held.is_empty() {
                println!("  seen while learning but not whitelisted (paranoid mode: built-in tools attackers often");
                println!("  use; blocked once learning ends; `phoswire allow <path>` if you use them yourself):");
                for h in &s.held {
                    println!("    {h}");
                }
            }
        }
        Reply::Rules { rules, paranoid } => {
            if rules.is_empty() {
                println!("The whitelist is empty.");
            }
            let mut unprotected = false;
            for (i, r) in rules.iter().enumerate() {
                let mut tags = vec![match r.source {
                    Source::Manual => "manual".to_string(),
                    Source::Learned => "learned".to_string(),
                }];
                if r.inbound {
                    tags.push("inbound".into());
                }
                if config::is_pattern(&r.path) {
                    tags.push("any version".into());
                } else if r.exact {
                    tags.push("this version only".into());
                }
                if !win::path_protected(&r.path) {
                    tags.push("unprotected path".into());
                    unprotected = true;
                }
                if r.local_only() {
                    tags.push("local network only".into());
                }
                if config::suspended(paranoid, r) {
                    tags.push("often abused, suspended by paranoid mode".into());
                } else if config::abused_tool(&r.path) {
                    tags.push("often abused".into());
                }
                println!("{:>3}  {}  ({}, {})", i + 1, r.subject(), tags.join(", "), age(r.added));
            }
            if rules.iter().any(|r| r.local_only()) {
                println!();
                println!("\"local network only\" rules reach private, link-local and multicast addresses and the networks");
                println!("this machine is on, nothing else. `System` gets this by default: it is file sharing, and any");
                println!("program can make it connect anywhere. `phoswire allow <path> --anywhere` lifts the limit.");
            }
            if rules.iter().any(|r| config::abused_tool(&r.path)) {
                println!();
                println!("\"often abused\" marks a tool that comes with Windows and that attackers use to download and run");
                println!("code. Keep such a rule only if you use the tool yourself. `phoswire paranoid on` keeps these");
                println!("tools off the network unless allowed by hand: learned rules for them are suspended, not deleted,");
                println!("and learning never whitelists them.");
            }
            if unprotected {
                println!();
                println!("Rules trust a path, not a file. \"unprotected path\" marks a rule whose file a program without");
                println!("administrator rights could replace: one outside Program Files and Windows, or in a folder");
                println!("there that ordinary users are allowed to write to.");
            }
            if rules.iter().any(|r| config::is_pattern(&r.path)) {
                println!();
                println!("A `*` in a rule stands for a version number: the rule follows a program that installs each");
                println!("update into a new folder. Only folders that just administrators can add to qualify.");
            }
        }
        Reply::Blocked { entries, .. } => {
            if entries.is_empty() {
                println!("Nothing has been blocked.");
            }
            for b in &entries {
                println!(
                    "{}  {} {} {}  x{}  {}{}",
                    b.path,
                    if b.inbound { "<-" } else { "->" },
                    protocol_name(b.protocol),
                    b.remote,
                    b.count,
                    age(b.last),
                    match (b.local_only, b.as_user) {
                        (true, _) => "  (outside the local network)",
                        (_, true) => "  (acting as a signed-in user)",
                        _ => "",
                    }
                );
                if b.remotes.len() > 1 {
                    println!("      also: {}", b.remotes[1..].join(", "));
                }
            }
            if entries.iter().any(|b| b.as_user) {
                println!();
                println!("\"acting as a signed-in user\": a Windows service connecting on a user's behalf, as Windows");
                println!("Update and account sign-in do. Rules for a service do not match these connections, so");
                println!("learning cannot fix them; `phoswire user-services on` allows them on TCP ports 80 and 443.");
            }
            if entries.iter().any(|b| b.local_only) {
                println!();
                println!("\"outside the local network\": the program is whitelisted for the local network only. For");
                println!("`System` this usually means something opened a \\\\host\\share path on the internet, which");
                println!("would hand over your password hash. `phoswire allow <path> --anywhere` lifts the limit.");
            }
        }
        Reply::Blocklists { lists, filters, errors } => {
            if lists.is_empty() {
                println!("No blocklists. `phoswire blocklist add spamhaus_drop` adds the recommended one.");
            }
            for b in &lists {
                println!("{:<24} {:>7} entries  updated {}  from {}", b.name, b.entries, age(b.updated), b.source);
                if b.downloaded() {
                    let next = blocklist::next_check(&b.name, b.updated, b.checked).saturating_sub(config::now());
                    println!("{:<24} downloaded daily; next check in {}h {}m", "", next / 3600, next % 3600 / 60);
                }
                if let Some(notice) = &b.notice {
                    println!("{:<24} {notice}", "");
                }
                if let Some(p) = b.preset.as_deref().and_then(blocklist::preset) {
                    println!("{:<24} {}", "", p.credit);
                }
                if let Some(e) = errors.get(&b.name) {
                    println!("{:<24} last download failed: {e}", "");
                }
            }
            if !lists.is_empty() {
                println!("{filters} filters in force (lists merged, overlaps removed)");
            }
        }
        Reply::BlocklistHits { hits } => {
            if hits.is_empty() {
                println!("No connection has been stopped by a blocklist.");
            }
            for h in &hits {
                println!(
                    "{}  -> {} {}  x{}  {}  [{}]",
                    h.path,
                    protocol_name(h.protocol),
                    h.remote,
                    h.count,
                    age(h.last),
                    h.lists.join(", ")
                );
            }
        }
        Reply::Connections { apps, .. } => {
            let (active, idle): (Vec<_>, Vec<_>) = apps.iter().partition(|a| !a.connections.is_empty());
            if active.is_empty() {
                println!("No whitelisted app has an open connection.");
            }
            for app in &active {
                let n = app.connections.len();
                println!("{}  ({n} connection{})", app.rule.subject(), if n == 1 { "" } else { "s" });
                for c in &app.connections {
                    println!(
                        "    {} {:<46} {:<12} pid {}",
                        if c.inbound { "<-" } else { "->" },
                        SocketAddr::new(c.remote, c.remote_port),
                        c.state,
                        c.pid
                    );
                }
            }
            if !idle.is_empty() {
                println!("{} other whitelisted app(s) have no open connections.", idle.len());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_hours_needs_learning_and_a_real_duration() {
        let parse = |args: &[&str]| Cli::try_parse_from([&["phoswire", "install"], args].concat());
        assert!(matches!(
            parse(&["--learning", "--hours", "24"]).map(|c| c.command),
            Ok(Command::Install { learning: true, hours: Some(24) })
        ));
        assert!(matches!(parse(&[]).map(|c| c.command), Ok(Command::Install { learning: false, hours: None })));
        assert!(parse(&["--hours", "24"]).is_err());
        assert!(parse(&["--learning", "--hours", "0"]).is_err());
    }

    #[test]
    fn allow_takes_one_scope_at_most() {
        let parse = |args: &[&str]| Cli::try_parse_from([&["phoswire", "allow", "System"], args].concat());
        assert!(matches!(
            parse(&["--anywhere"]).map(|c| c.command),
            Ok(Command::Allow { local: false, anywhere: true, .. })
        ));
        assert!(matches!(parse(&["--local"]).map(|c| c.command), Ok(Command::Allow { local: true, anywhere: false, .. })));
        assert!(matches!(parse(&[]).map(|c| c.command), Ok(Command::Allow { local: false, anywhere: false, .. })));
        assert!(parse(&["--local", "--anywhere"]).is_err());
    }

    #[test]
    fn user_services_takes_on_off_or_default() {
        let parse = |arg: &str| match Cli::try_parse_from(["phoswire", "user-services", arg]).map(|c| c.command) {
            Ok(Command::UserServices { setting }) => Some(setting.choice()),
            _ => None,
        };
        assert_eq!(parse("on"), Some(Some(true)));
        assert_eq!(parse("off"), Some(Some(false)));
        assert_eq!(parse("default"), Some(None));
        assert_eq!(parse("maybe"), None);
    }

    #[test]
    fn paranoid_takes_on_or_off() {
        let parse = |arg: &str| Cli::try_parse_from(["phoswire", "paranoid", arg]).map(|c| c.command);
        assert!(matches!(parse("on"), Ok(Command::Paranoid { on: true })));
        assert!(matches!(parse("off"), Ok(Command::Paranoid { on: false })));
        assert!(parse("maybe").is_err());
        assert!(Cli::try_parse_from(["phoswire", "paranoid"]).is_err());
    }
}
