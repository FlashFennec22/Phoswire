//! Windows Filtering Platform engine.
//!
//! Phoswire owns one sublayer. Within it a low-weight block-all filter is
//! overridden by higher-weight permits for whitelisted apps. WFP arbitrates
//! across sublayers so that a block from any of them wins, which means
//! traffic must be accepted by both Phoswire and Windows Firewall.
//!
//! IP blocklists live in a second sublayer that holds nothing but blocks.
//! Arbitration makes them win over every permit in the first, the app
//! whitelist and learning mode's catch-all included, so no program reaches a
//! listed address. Being separate, the thousands of blocklist filters are
//! not rebuilt each time the whitelist changes.
//!
//! The session is dynamic: every object added here disappears when the engine
//! handle closes, so a crashed or stopped service never leaves the machine
//! locked out.

use std::collections::HashSet;
use std::mem::zeroed;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::{null, null_mut};
use std::sync::mpsc::SyncSender;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

use crate::blocklist::Net;
use crate::config::{self, Config, Mode, Rule, SYSTEM_APP};
use crate::win::{self, wide, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP};

const SUBLAYER_KEY: GUID = GUID::from_u128(0x7068_6f73_7769_7265_a1f0_3c5d_9e2b_4a61);
const BLOCKLIST_SUBLAYER_KEY: GUID = GUID::from_u128(0x7068_6f73_7769_7265_b10c_3c5d_9e2b_4a61);
/// Above the whitelist's sublayer, so that when both would drop a
/// connection the event names the blocklist filter and the hit is recorded
/// as one.
const BLOCKLIST_SUBLAYER_WEIGHT: u16 = 0x8100;
const FILTER_NOT_FOUND: u32 = windows_sys::Win32::Foundation::FWP_E_FILTER_NOT_FOUND as u32;

const W_BLOCK: u8 = 0;
const W_LEARN: u8 = 1;
/// Above learning's catch-all permit, below every rule: in paranoid mode
/// the abused tools stay blocked while learning, unless allowed by hand.
const W_PARANOID: u8 = 4;
/// Above learning's catch-all permit, below every rule: while learning, a
/// program whitelisted for the local network only is blocked everywhere
/// else, as the default block does outside learning.
const W_LOCAL_ONLY: u8 = 5;
/// Services acting as a signed-in user. Its own weight only so that it can
/// be told from the rules.
const W_USER_SERVICES: u8 = 7;
const W_APP: u8 = 8;
const _: () = assert!(W_LEARN < W_PARANOID && W_PARANOID < W_APP);
const _: () = assert!(W_LEARN < W_LOCAL_ONLY && W_LOCAL_ONLY + 1 < W_APP);
const _: () = assert!(W_LOCAL_ONLY + 1 < W_USER_SERVICES && W_USER_SERVICES < W_APP);
const W_ESSENTIAL: u8 = 12;
const W_LOOPBACK: u8 = 15;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Layer {
    ConnectV4,
    ConnectV6,
    AcceptV4,
    AcceptV6,
}

impl Layer {
    pub const ALL: [Layer; 4] = [Layer::ConnectV4, Layer::ConnectV6, Layer::AcceptV4, Layer::AcceptV6];
    const OUTBOUND: [Layer; 2] = [Layer::ConnectV4, Layer::ConnectV6];
    const INBOUND: [Layer; 2] = [Layer::AcceptV4, Layer::AcceptV6];

    fn key(self) -> GUID {
        match self {
            Layer::ConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            Layer::ConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            Layer::AcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            Layer::AcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        }
    }

    pub fn is_inbound(self) -> bool {
        matches!(self, Layer::AcceptV4 | Layer::AcceptV6)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cond {
    Loopback,
    Protocol(u8),
    /// For ICMP this field carries the ICMP type.
    LocalPort(u16),
    RemotePort(u16),
    /// WFP application identifier blob.
    App(Vec<u8>),
    /// Self-relative security descriptor the caller's token must pass.
    UserSd(Vec<u8>),
    /// The remote address is in this network.
    RemoteNet(Net),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterSpec {
    pub name: String,
    pub layer: Layer,
    pub permit: bool,
    pub weight: u8,
    /// Conditions on different fields are ANDed; repeats of a field are ORed.
    pub conds: Vec<Cond>,
}

impl FilterSpec {
    fn permit(name: impl Into<String>, layer: Layer, weight: u8, conds: Vec<Cond>) -> Self {
        FilterSpec { name: name.into(), layer, permit: true, weight, conds }
    }
}

/// What lets the service download blocklists while a download runs, and
/// only then: TCP to port 443, from this executable, running as this
/// account. A permanent permit for `phoswire.exe` would be a way out for
/// anything able to start a copy of it and inject code into that copy.
pub fn fetch_permit(app: Vec<u8>, user_sd: Vec<u8>) -> Vec<FilterSpec> {
    Layer::OUTBOUND
        .iter()
        .map(|&layer| {
            FilterSpec::permit(
                "Phoswire: blocklist download",
                layer,
                W_ESSENTIAL,
                vec![Cond::App(app.clone()), Cond::UserSd(user_sd.clone()), Cond::Protocol(IPPROTO_TCP), Cond::RemotePort(443)],
            )
        })
        .collect()
}

/// One outbound block per network, for the blocklist sublayer. Inbound is
/// left alone: unsolicited connections reach only programs with an inbound
/// rule, and the threat a blocklist answers is a program calling out.
pub fn build_blocklist(nets: &[Net]) -> Vec<FilterSpec> {
    nets.iter()
        .map(|net| FilterSpec {
            name: format!("Phoswire blocklist: {net}"),
            layer: if net.addr.is_ipv4() { Layer::ConnectV4 } else { Layer::ConnectV6 },
            permit: false,
            weight: 0,
            conds: vec![Cond::RemoteNet(*net)],
        })
        .collect()
}

/// What counts as the local network wherever the machine is: private and
/// link-local addresses, broadcast and multicast.
///
/// Carrier-grade NAT space (100.64.0.0/10) is left out: there it is the
/// provider's network, shared with its other customers.
const LOCAL_NETS: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

/// On-link prefixes broader than these are not taken for the local
/// network: no real network is that large, so it is a misconfiguration or
/// someone on the network announcing it to widen what the kernel may reach.
const MIN_ONLINK_V4: u8 = 8;
const MIN_ONLINK_V6: u8 = 32;

/// The networks a rule limited to the local network may reach (see
/// [`config::Scope::Local`]): [`LOCAL_NETS`], plus the networks the machine
/// is itself on. Those cover a LAN that uses public addresses, and IPv6,
/// where machines on a LAN talk to each other by global address.
pub fn local_nets() -> Vec<Net> {
    local_nets_with(&win::onlink_prefixes())
}

fn local_nets_with(onlink: &[(IpAddr, u8)]) -> Vec<Net> {
    let mut nets: Vec<Net> = LOCAL_NETS.iter().map(|s| Net::parse(s).expect("valid network")).collect();
    let fixed = nets.len();
    for &(addr, prefix) in onlink {
        let min = if addr.is_ipv4() { MIN_ONLINK_V4 } else { MIN_ONLINK_V6 };
        let Some(net) = Net::new(addr, prefix).filter(|_| prefix >= min) else { continue };
        if !nets.iter().any(|n| n.covers(&net)) {
            nets.push(net);
        }
    }
    // A stable order, so the same networks always make the same filters.
    nets[fixed..].sort();
    nets
}

/// True when `addr` is on the local network as [`local_nets`] defines it.
///
/// The fixed networks are tried first, so the machine's addresses are only
/// looked up for an address outside them.
pub fn is_local(addr: IpAddr) -> bool {
    LOCAL_NETS.iter().filter_map(|s| Net::parse(s)).any(|n| n.contains(addr))
        || local_nets().iter().any(|n| n.contains(addr))
}

/// The services that find and download Windows updates. They are allowed out
/// of the box, so that a machine set up without learning mode is not cut off
/// from security updates without anyone noticing. BITS is left out: it
/// downloads for any program that asks. Delivery Optimization (`DoSvc`) can
/// be asked too, but nearly all update downloads go through it.
const UPDATE_SERVICES: [&str; 3] = ["wuauserv", "UsoSvc", "DoSvc"];

/// Builds the WFP application id for an executable path.
pub fn app_id(path: &str) -> Result<Vec<u8>, String> {
    if path.eq_ignore_ascii_case(SYSTEM_APP) {
        return Ok(wide(SYSTEM_APP).iter().flat_map(|c| c.to_le_bytes()).collect());
    }
    // Network shares and raw device paths (what WFP reports for an app with
    // no drive letter) are used as they are, without opening the file.
    if let Some(nt) = win::device_path(path) {
        return Ok(wide(&nt).iter().flat_map(|c| c.to_le_bytes()).collect());
    }
    unsafe {
        let mut blob: *mut FWP_BYTE_BLOB = null_mut();
        let rc = FwpmGetAppIdFromFileName0(wide(path).as_ptr(), &mut blob);
        if rc != 0 || blob.is_null() {
            // 2/3/0x7b: file, path or name not found. Anything else (typically
            // access denied from a self-protecting security product) means the
            // file is there but cannot be opened, so derive the id from the path.
            let missing = matches!(rc, 2 | 3 | 0x7b);
            return match win::dos_to_nt(path) {
                Some(nt) if !missing => Ok(wide(&nt).iter().flat_map(|c| c.to_le_bytes()).collect()),
                _ => Err(format!("cannot resolve `{path}` (error {rc:#x}); is the file missing?")),
            };
        }
        let bytes = std::slice::from_raw_parts((*blob).data, (*blob).size as usize).to_vec();
        FwpmFreeMemory0(&mut blob as *mut _ as *mut *mut core::ffi::c_void);
        Ok(bytes)
    }
}

/// The application id for a rule already in the whitelist. Unlike `app_id`,
/// a missing file is not an error: an update may have the file out of the
/// way for a moment, and skipping the rule then would block the program
/// until the next reload. The id is derived from the path instead, which is
/// what WFP will report once the file is back.
fn rule_app_id(path: &str) -> Result<Vec<u8>, String> {
    app_id(path).or_else(|e| match win::dos_to_nt(path) {
        Some(nt) => Ok(wide(&nt).iter().flat_map(|c| c.to_le_bytes()).collect()),
        None => Err(e),
    })
}

/// The application ids a rule stands for: one, or for a version pattern
/// one per version installed. Problems worth knowing about go to `warnings`.
fn rule_app_ids(rule: &Rule, warnings: &mut Vec<String>) -> Result<Vec<Vec<u8>>, String> {
    if !config::is_pattern(&rule.path) {
        return rule_app_id(&rule.path).map(|id| vec![id]);
    }
    // Checked on every reload, not only when the pattern was made, in case
    // the folder's permissions have been loosened since.
    if !win::pattern_protected(&rule.path) {
        return Err(format!(
            "`{}`: programs without administrator rights may add folders there, so trusting any version \
             found in it is not safe; allow the program with --exact instead",
            rule.path
        ));
    }
    let (paths, more) = match config::expand_pattern(&rule.path) {
        Ok(found) => found,
        // Uninstalled: nothing to allow, nothing to warn about.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("`{}`: {e}", rule.path)),
    };
    if more {
        warnings.push(format!(
            "`{}` matches more than {} versions; only the {} highest are allowed",
            rule.path,
            config::MAX_VERSIONS,
            config::MAX_VERSIONS
        ));
    }
    paths.iter().map(|p| rule_app_id(p)).collect()
}

/// Translates the configuration into the full filter set. Rules that cannot
/// be resolved are skipped and reported as warnings rather than failing the
/// whole policy.
pub fn build_policy(cfg: &Config) -> (Vec<FilterSpec>, Vec<String>) {
    let mut specs = Vec::new();
    let mut warnings = Vec::new();
    if cfg.mode == Mode::Disabled {
        return (specs, warnings);
    }

    for layer in Layer::ALL {
        specs.push(FilterSpec::permit("Phoswire: loopback", layer, W_LOOPBACK, vec![Cond::Loopback]));
    }

    let svchost = app_id(&win::system_svchost());

    // DHCP, without which the machine never gets an address. Limited to the
    // DHCP Client service so the ports are not an open channel for any app;
    // if the service cannot be resolved the rule stays, unscoped, rather than
    // costing the machine its address.
    let dhcp_scope = match (svchost.clone(), win::service_sd("Dhcp")) {
        (Ok(app), Ok(sd)) => vec![Cond::App(app.clone()), Cond::UserSd(sd)],
        (Err(e), _) | (_, Err(e)) => {
            warnings.push(format!("DHCP rules are not limited to the DHCP Client service: {e}"));
            Vec::new()
        }
    };
    let dhcp = |local: u16, remote: u16| {
        let mut conds = dhcp_scope.clone();
        conds.extend([Cond::Protocol(IPPROTO_UDP), Cond::LocalPort(local), Cond::RemotePort(remote)]);
        conds
    };
    for layer in [Layer::ConnectV4, Layer::AcceptV4] {
        specs.push(FilterSpec::permit("Phoswire: DHCP", layer, W_ESSENTIAL, dhcp(68, 67)));
    }
    for layer in [Layer::ConnectV6, Layer::AcceptV6] {
        specs.push(FilterSpec::permit("Phoswire: DHCPv6", layer, W_ESSENTIAL, dhcp(546, 547)));
        // Router/neighbour solicitation and advertisement: IPv6's ARP.
        let mut conds = vec![Cond::Protocol(IPPROTO_ICMPV6)];
        conds.extend((133..=136).map(Cond::LocalPort));
        specs.push(FilterSpec::permit("Phoswire: IPv6 neighbour discovery", layer, W_ESSENTIAL, conds));
    }

    // Windows Update, BITS, account sign-in: services that take on the
    // user's identity, which no rule for the service matches (see
    // `Config::user_services_allowed`).
    if cfg.user_services_allowed() {
        match (svchost.clone(), win::signed_in_user_sd()) {
            (Ok(app), Ok(sd)) => {
                for layer in Layer::OUTBOUND {
                    specs.push(FilterSpec::permit(
                        "Phoswire: Windows services acting as a signed-in user",
                        layer,
                        W_USER_SERVICES,
                        vec![
                            Cond::App(app.clone()),
                            Cond::UserSd(sd.clone()),
                            Cond::Protocol(IPPROTO_TCP),
                            Cond::RemotePort(80),
                            Cond::RemotePort(443),
                        ],
                    ));
                }
            }
            (Err(e), _) | (_, Err(e)) => warnings.push(format!(
                "Windows services acting as a signed-in user are not allowed, so Windows Update may fail: {e}"
            )),
        }
    }

    // The requests they make as themselves; the permit above has the rest.
    for service in UPDATE_SERVICES {
        match (svchost.clone(), win::service_sd(service)) {
            (Ok(app), Ok(sd)) => {
                for layer in Layer::OUTBOUND {
                    specs.push(FilterSpec::permit(
                        format!("Phoswire: Windows Update ({service})"),
                        layer,
                        W_ESSENTIAL,
                        vec![
                            Cond::App(app.clone()),
                            Cond::UserSd(sd.clone()),
                            Cond::Protocol(IPPROTO_TCP),
                            Cond::RemotePort(80),
                            Cond::RemotePort(443),
                        ],
                    ));
                }
            }
            (Err(e), _) | (_, Err(e)) => warnings.push(format!("Windows Update rule for {service} skipped: {e}")),
        }
    }

    // Clock sync, scoped to the Windows Time service only. A clock that has
    // drifted far enough makes every secure connection fail.
    match (svchost.clone(), win::service_sd("W32Time")) {
        (Ok(app), Ok(sd)) => {
            for layer in Layer::OUTBOUND {
                specs.push(FilterSpec::permit(
                    "Phoswire: clock sync",
                    layer,
                    W_ESSENTIAL,
                    vec![
                        Cond::App(app.clone()),
                        Cond::UserSd(sd.clone()),
                        Cond::Protocol(IPPROTO_UDP),
                        Cond::RemotePort(123),
                    ],
                ));
            }
        }
        (Err(e), _) | (_, Err(e)) => warnings.push(format!("clock sync rule skipped: {e}")),
    }

    // Name resolution, scoped to the DNS Client service only.
    match (svchost, win::service_sd("Dnscache")) {
        (Ok(app), Ok(sd)) => {
            for layer in Layer::OUTBOUND {
                specs.push(FilterSpec::permit(
                    "Phoswire: DNS client",
                    layer,
                    W_ESSENTIAL,
                    vec![Cond::App(app.clone()), Cond::UserSd(sd.clone()), Cond::RemotePort(53)],
                ));
            }
        }
        (Err(e), _) | (_, Err(e)) => warnings.push(format!("DNS client rule skipped: {e}")),
    }

    // Looked up once, and only when some rule needs it.
    let mut local: Option<Vec<Net>> = None;
    for rule in cfg.active_rules() {
        // Several application ids in one filter are ORed.
        let mut conds: Vec<Cond> = match rule_app_ids(rule, &mut warnings) {
            Ok(ids) if ids.is_empty() => continue,
            Ok(ids) => ids.into_iter().map(Cond::App).collect(),
            Err(e) => {
                warnings.push(format!("rule skipped: {e}"));
                continue;
            }
        };
        if let Some(service) = &rule.service {
            match win::service_sd(service) {
                Ok(sd) => conds.push(Cond::UserSd(sd)),
                Err(e) => {
                    warnings.push(format!("rule skipped: {e}"));
                    continue;
                }
            }
        }
        let name = format!("Phoswire: {}", rule.subject());
        let nets = rule.local_only().then(|| local.get_or_insert_with(local_nets).as_slice());
        // Several remote networks in one filter are ORed too; each layer
        // takes the networks of its own address family.
        let conds_for = |layer: Layer| -> Vec<Cond> {
            let mut c = conds.clone();
            if let Some(nets) = nets {
                let v6 = matches!(layer, Layer::ConnectV6 | Layer::AcceptV6);
                c.extend(nets.iter().filter(|n| n.addr.is_ipv6() == v6).map(|&n| Cond::RemoteNet(n)));
            }
            c
        };
        for layer in Layer::OUTBOUND {
            specs.push(FilterSpec::permit(name.clone(), layer, W_APP, conds_for(layer)));
        }
        if rule.inbound {
            for layer in Layer::INBOUND {
                specs.push(FilterSpec::permit(name.clone(), layer, W_APP, conds_for(layer)));
            }
        }
        // Learning's catch-all permit would let through what the permit
        // above leaves out. A rule for the same program that reaches
        // anywhere still wins: its permit weighs more than this block.
        // Inbound needs nothing: learning blocks it by default.
        if cfg.mode == Mode::Learning && rule.local_only() {
            for layer in Layer::OUTBOUND {
                specs.push(FilterSpec {
                    name: format!("{name} (outside the local network)"),
                    layer,
                    permit: false,
                    weight: W_LOCAL_ONLY,
                    conds: conds.clone(),
                });
            }
        }
    }

    if cfg.mode == Mode::Learning {
        // Outbound is open while learning; the allow events these filters
        // generate are what the learner listens for.
        for layer in Layer::OUTBOUND {
            specs.push(FilterSpec::permit("Phoswire: learning", layer, W_LEARN, vec![]));
        }
        // Until learning has made a rule for the kernel, the catch-all would
        // let its first connections go anywhere. It gets what that rule will
        // get (see `config::default_scope`), and the allow events of the
        // permit are what learning makes the rule from.
        if !cfg.active_rules().any(|r| r.path.eq_ignore_ascii_case(SYSTEM_APP)) {
            match app_id(SYSTEM_APP) {
                Ok(id) => {
                    let system = vec![Cond::App(id)];
                    let nets = local.get_or_insert_with(local_nets);
                    for layer in Layer::OUTBOUND {
                        let v6 = matches!(layer, Layer::ConnectV6);
                        let mut local_conds = system.clone();
                        local_conds.extend(nets.iter().filter(|n| n.addr.is_ipv6() == v6).map(|&n| Cond::RemoteNet(n)));
                        specs.push(FilterSpec::permit(
                            "Phoswire: learning (System, local network)",
                            layer,
                            W_LOCAL_ONLY + 1,
                            local_conds,
                        ));
                        specs.push(FilterSpec {
                            name: "Phoswire: learning (System, outside the local network)".into(),
                            layer,
                            permit: false,
                            weight: W_LOCAL_ONLY,
                            conds: system.clone(),
                        });
                    }
                }
                Err(e) => warnings.push(format!("System is not kept on the local network while learning: {e}")),
            }
        }
        // In normal mode the default block already stops them.
        if cfg.paranoid {
            let mut apps: Vec<Cond> = Vec::new();
            for path in config::abused_tool_files() {
                match app_id(&path) {
                    Ok(id) if !apps.contains(&Cond::App(id.clone())) => apps.push(Cond::App(id)),
                    Ok(_) => {}
                    Err(e) => warnings.push(format!("paranoid mode cannot block {path} while learning: {e}")),
                }
            }
            if !apps.is_empty() {
                for layer in Layer::OUTBOUND {
                    specs.push(FilterSpec {
                        name: "Phoswire: paranoid mode".into(),
                        layer,
                        permit: false,
                        weight: W_PARANOID,
                        conds: apps.clone(),
                    });
                }
            }
        }
    }
    let blocked: &[Layer] = if cfg.mode == Mode::Learning { &Layer::INBOUND } else { &Layer::ALL };
    for &layer in blocked {
        specs.push(FilterSpec {
            name: "Phoswire: default block".into(),
            layer,
            permit: false,
            weight: W_BLOCK,
            conds: vec![],
        });
    }
    (specs, warnings)
}

// ---------------------------------------------------------------------------
// Net events
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct NetEvent {
    pub allowed: bool,
    pub filter_id: u64,
    pub layer_id: u16,
    pub loopback: bool,
    /// NT device path of the executable, when WFP knows it.
    pub app: Option<String>,
    /// The connection was made with the identity of a person's account
    /// rather than a service's.
    pub as_user: bool,
    pub protocol: u8,
    pub v6: bool,
    pub local_port: u16,
    pub remote: Option<IpAddr>,
    pub remote_port: u16,
}

unsafe extern "system" fn on_net_event(context: *mut core::ffi::c_void, event: *const FWPM_NET_EVENT2) {
    if context.is_null() || event.is_null() {
        return;
    }
    let ev = &*event;
    let (allowed, filter_id, layer_id, loopback) = match ev.r#type {
        FWPM_NET_EVENT_TYPE_CLASSIFY_DROP if !ev.Anonymous.classifyDrop.is_null() => {
            let d = &*ev.Anonymous.classifyDrop;
            (false, d.filterId, d.layerId, d.isLoopback != 0)
        }
        FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW if !ev.Anonymous.classifyAllow.is_null() => {
            let a = &*ev.Anonymous.classifyAllow;
            (true, a.filterId, a.layerId, a.isLoopback != 0)
        }
        _ => return,
    };
    let h = &ev.header;
    let has = |flag: u32| h.flags & flag != 0;
    let app = (has(FWPM_NET_EVENT_FLAG_APP_ID_SET) && !h.appId.data.is_null() && h.appId.size >= 2).then(|| {
        let units = std::slice::from_raw_parts(h.appId.data as *const u16, h.appId.size as usize / 2);
        let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
        String::from_utf16_lossy(&units[..end])
    });
    let v6 = has(FWPM_NET_EVENT_FLAG_IP_VERSION_SET) && h.ipVersion == FWP_IP_VERSION_V6;
    let remote = has(FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET).then(|| {
        if v6 {
            IpAddr::V6(Ipv6Addr::from(h.Anonymous2.remoteAddrV6.byteArray16))
        } else {
            IpAddr::V4(Ipv4Addr::from(h.Anonymous2.remoteAddrV4))
        }
    });
    let out = NetEvent {
        allowed,
        filter_id,
        layer_id,
        loopback,
        app,
        as_user: has(FWPM_NET_EVENT_FLAG_USER_ID_SET)
            && win::sid_to_string(h.userId.cast()).is_some_and(|s| win::is_user_sid(&s)),
        protocol: if has(FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET) { h.ipProtocol } else { 0 },
        v6,
        local_port: if has(FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET) { h.localPort } else { 0 },
        remote,
        remote_port: if has(FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET) { h.remotePort } else { 0 },
    };
    // Keep the WFP callback thread free: all real work happens on the receiver.
    // The queue is bounded; under a flood, events are dropped rather than
    // letting a local program grow the service's memory without limit.
    let _ = (*(context as *const SyncSender<NetEvent>)).try_send(out);
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

pub struct Engine {
    /// Dynamic session that owns the sublayer and filters.
    handle: HANDLE,
    /// Ordinary session for engine options and the event subscription, which
    /// WFP refuses from a dynamic session (FWP_E_DYNAMIC_SESSION_IN_PROGRESS).
    control: HANDLE,
    events: HANDLE,
    /// True while the "report allowed connections" keyword is on because we set it.
    allow_events_ours: bool,
    filter_ids: Vec<u64>,
    block_ids: HashSet<u64>,
    /// What `filter_ids` were made from.
    specs: Vec<FilterSpec>,
    /// The blocklist sublayer's filters, kept apart from the rest.
    blocklist_ids: Vec<u64>,
    blocklist_set: HashSet<u64>,
    blocklist_specs: Vec<FilterSpec>,
    /// The download permit, while a download runs (see [`fetch_permit`]).
    fetch_ids: Vec<u64>,
    /// Run-time layer ids, as reported in net events.
    layer_ids: Vec<(u16, Layer)>,
}

// The handle is an RPC binding that is safe to use from any single thread at
// a time; the service keeps the engine behind a mutex.
unsafe impl Send for Engine {}

fn check(what: &str, rc: u32) -> Result<(), String> {
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("{what} failed (error {rc:#010x})"))
    }
}

impl Engine {
    pub fn open() -> Result<Engine, String> {
        unsafe {
            let mut name = wide("Phoswire");
            let mut session: FWPM_SESSION0 = zeroed();
            session.displayData.name = name.as_mut_ptr();
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
            session.txnWaitTimeoutInMSec = 5000;
            let mut handle: HANDLE = null_mut();
            check(
                "opening the filter engine",
                FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut handle),
            )?;
            let mut control: HANDLE = null_mut();
            let control_session: FWPM_SESSION0 = zeroed();
            let rc = FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &control_session, &mut control);
            if rc != 0 {
                FwpmEngineClose0(handle);
                return Err(format!("opening the control session failed (error {rc:#010x})"));
            }
            // From here on, dropping `engine` closes both handles.
            let mut engine = Engine {
                handle,
                control,
                events: null_mut(),
                allow_events_ours: false,
                filter_ids: Vec::new(),
                block_ids: HashSet::new(),
                specs: Vec::new(),
                blocklist_ids: Vec::new(),
                blocklist_set: HashSet::new(),
                blocklist_specs: Vec::new(),
                fetch_ids: Vec::new(),
                layer_ids: Vec::new(),
            };

            let mut sublayer: FWPM_SUBLAYER0 = zeroed();
            sublayer.subLayerKey = SUBLAYER_KEY;
            sublayer.displayData.name = name.as_mut_ptr();
            sublayer.weight = 0x8000;
            check("adding the sublayer", FwpmSubLayerAdd0(handle, &sublayer, null_mut()))?;

            let mut bl_name = wide("Phoswire blocklist");
            let mut sublayer: FWPM_SUBLAYER0 = zeroed();
            sublayer.subLayerKey = BLOCKLIST_SUBLAYER_KEY;
            sublayer.displayData.name = bl_name.as_mut_ptr();
            sublayer.weight = BLOCKLIST_SUBLAYER_WEIGHT;
            check("adding the blocklist sublayer", FwpmSubLayerAdd0(handle, &sublayer, null_mut()))?;

            for layer in Layer::ALL {
                let mut info: *mut FWPM_LAYER0 = null_mut();
                check("querying a layer", FwpmLayerGetByKey0(handle, &layer.key(), &mut info))?;
                engine.layer_ids.push(((*info).layerId, layer));
                FwpmFreeMemory0(&mut info as *mut _ as *mut *mut core::ffi::c_void);
            }
            Ok(engine)
        }
    }

    pub fn filter_count(&self) -> usize {
        self.filter_ids.len()
    }

    /// How many of the filters we installed the engine no longer has (or can
    /// no longer be asked about). Anything but zero means traffic is not
    /// being filtered as configured.
    pub fn missing_filters(&self) -> usize {
        self.filter_ids.iter().filter(|&&id| !self.filter_exists(id)).count()
    }

    /// True while the machine-wide "report allowed connections" flag is on
    /// because Phoswire turned it on.
    pub fn allow_events_ours(&self) -> bool {
        self.allow_events_ours
    }

    /// Takes responsibility for the flag when a previous run of the service
    /// turned it on and died before turning it off again.
    pub fn adopt_allow_events(&mut self) {
        self.allow_events_ours = true;
    }

    pub fn layer(&self, layer_id: u16) -> Option<Layer> {
        self.layer_ids.iter().find(|(id, _)| *id == layer_id).map(|(_, l)| *l)
    }

    pub fn is_default_block(&self, filter_id: u64) -> bool {
        self.block_ids.contains(&filter_id)
    }

    /// True when the filters last applied were made from exactly `specs`.
    pub fn is_current(&self, specs: &[FilterSpec]) -> bool {
        self.specs == specs
    }

    /// Atomically replaces every Phoswire filter with `specs`. On failure the
    /// previous filter set stays in force.
    pub fn apply(&mut self, specs: &[FilterSpec]) -> Result<(), String> {
        let ids = self.replace(SUBLAYER_KEY, &self.filter_ids, specs)?;
        self.block_ids = ids.iter().zip(specs).filter(|(_, s)| !s.permit).map(|(&id, _)| id).collect();
        self.filter_ids = ids;
        self.specs = specs.to_vec();
        Ok(())
    }

    /// Atomically replaces the blocklist filters with `specs` (from
    /// [`build_blocklist`]). On failure the previous set stays in force.
    pub fn apply_blocklist(&mut self, specs: &[FilterSpec]) -> Result<(), String> {
        let ids = self.replace(BLOCKLIST_SUBLAYER_KEY, &self.blocklist_ids, specs)?;
        self.blocklist_set = ids.iter().copied().collect();
        self.blocklist_ids = ids;
        self.blocklist_specs = specs.to_vec();
        Ok(())
    }

    /// Installs the blocklist filters last applied again, as new filters.
    pub fn reinstall_blocklist(&mut self) -> Result<(), String> {
        let specs = std::mem::take(&mut self.blocklist_specs);
        let result = self.apply_blocklist(&specs);
        if result.is_err() {
            self.blocklist_specs = specs;
        }
        result
    }

    pub fn blocklist_is_current(&self, specs: &[FilterSpec]) -> bool {
        self.blocklist_specs == specs
    }

    pub fn blocklist_count(&self) -> usize {
        self.blocklist_ids.len()
    }

    pub fn is_blocklist(&self, filter_id: u64) -> bool {
        self.blocklist_set.contains(&filter_id)
    }

    /// Installs `specs` (from [`fetch_permit`]) as the download permit, or
    /// with `&[]` removes it. Kept apart from the whitelist's filters, so a
    /// whitelist change during a download neither drops nor keeps it.
    pub fn set_fetch_permit(&mut self, specs: &[FilterSpec]) -> Result<(), String> {
        self.fetch_ids = self.replace(SUBLAYER_KEY, &self.fetch_ids, specs)?;
        Ok(())
    }

    pub fn is_fetch_permit(&self, filter_id: u64) -> bool {
        self.fetch_ids.contains(&filter_id)
    }

    /// Whether blocklist filters have gone from the engine. Asking about
    /// each of tens of thousands every check would be slow, so a sample
    /// spread over the set is asked about; whatever removes filters behind
    /// our back (another tool, a reset of the filter engine) rarely takes
    /// just a few.
    pub fn blocklist_missing(&self) -> bool {
        const SAMPLE: usize = 32;
        let ids = &self.blocklist_ids;
        let step = ids.len().div_ceil(SAMPLE).max(1);
        ids.iter().step_by(step).chain(ids.last()).any(|&id| !self.filter_exists(id))
    }

    fn filter_exists(&self, id: u64) -> bool {
        unsafe {
            let mut filter: *mut FWPM_FILTER0 = null_mut();
            let rc = FwpmFilterGetById0(self.handle, id, &mut filter);
            if !filter.is_null() {
                FwpmFreeMemory0(&mut filter as *mut _ as *mut *mut core::ffi::c_void);
            }
            rc == 0
        }
    }

    /// In one transaction, deletes `old` and adds `specs` to `sublayer`;
    /// returns the new filter ids, in the order of `specs`.
    fn replace(&self, sublayer: GUID, old: &[u64], specs: &[FilterSpec]) -> Result<Vec<u64>, String> {
        unsafe {
            check("starting a transaction", FwpmTransactionBegin0(self.handle, 0))?;
            let result = (|| {
                for &id in old {
                    // A filter another tool already removed is as good as
                    // removed; failing here would freeze the policy for good.
                    match FwpmFilterDeleteById0(self.handle, id) {
                        FILTER_NOT_FOUND => {}
                        rc => check("removing a filter", rc)?,
                    }
                }
                specs.iter().map(|spec| self.add_filter(spec, sublayer)).collect::<Result<Vec<u64>, String>>()
            })();
            match result {
                Ok(ids) => {
                    if let Err(e) = check("committing filters", FwpmTransactionCommit0(self.handle)) {
                        FwpmTransactionAbort0(self.handle);
                        return Err(e);
                    }
                    Ok(ids)
                }
                Err(e) => {
                    FwpmTransactionAbort0(self.handle);
                    Err(e)
                }
            }
        }
    }

    unsafe fn add_filter(&self, spec: &FilterSpec, sublayer: GUID) -> Result<u64, String> {
        let mut name = wide(&spec.name);
        // Boxed so the pointers stored in the conditions stay valid.
        let mut blobs: Vec<Box<FWP_BYTE_BLOB>> = Vec::new();
        let mut v4_masks: Vec<Box<FWP_V4_ADDR_AND_MASK>> = Vec::new();
        let mut v6_masks: Vec<Box<FWP_V6_ADDR_AND_MASK>> = Vec::new();
        let mut conds: Vec<FWPM_FILTER_CONDITION0> = Vec::with_capacity(spec.conds.len());
        for cond in &spec.conds {
            let mut c: FWPM_FILTER_CONDITION0 = zeroed();
            c.matchType = FWP_MATCH_EQUAL;
            match cond {
                Cond::Loopback => {
                    c.fieldKey = FWPM_CONDITION_FLAGS;
                    c.matchType = FWP_MATCH_FLAGS_ALL_SET;
                    c.conditionValue.r#type = FWP_UINT32;
                    c.conditionValue.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
                }
                Cond::Protocol(p) => {
                    c.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
                    c.conditionValue.r#type = FWP_UINT8;
                    c.conditionValue.Anonymous.uint8 = *p;
                }
                Cond::LocalPort(p) => {
                    c.fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
                    c.conditionValue.r#type = FWP_UINT16;
                    c.conditionValue.Anonymous.uint16 = *p;
                }
                Cond::RemotePort(p) => {
                    c.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
                    c.conditionValue.r#type = FWP_UINT16;
                    c.conditionValue.Anonymous.uint16 = *p;
                }
                Cond::App(bytes) | Cond::UserSd(bytes) => {
                    let mut blob = Box::new(FWP_BYTE_BLOB {
                        size: bytes.len() as u32,
                        data: bytes.as_ptr() as *mut u8,
                    });
                    let ptr: *mut FWP_BYTE_BLOB = &mut *blob;
                    blobs.push(blob);
                    if matches!(cond, Cond::App(_)) {
                        c.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                        c.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
                        c.conditionValue.Anonymous.byteBlob = ptr;
                    } else {
                        c.fieldKey = FWPM_CONDITION_ALE_USER_ID;
                        c.conditionValue.r#type = FWP_SECURITY_DESCRIPTOR_TYPE;
                        c.conditionValue.Anonymous.sd = ptr;
                    }
                }
                Cond::RemoteNet(net) => {
                    c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                    match net.addr {
                        IpAddr::V4(a) => {
                            let mut m = Box::new(FWP_V4_ADDR_AND_MASK {
                                // WFP takes IPv4 addresses as host-order numbers.
                                addr: u32::from(a),
                                mask: if net.prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(net.prefix)) },
                            });
                            c.conditionValue.r#type = FWP_V4_ADDR_MASK;
                            c.conditionValue.Anonymous.v4AddrMask = &mut *m;
                            v4_masks.push(m);
                        }
                        IpAddr::V6(a) => {
                            let mut m = Box::new(FWP_V6_ADDR_AND_MASK { addr: a.octets(), prefixLength: net.prefix });
                            c.conditionValue.r#type = FWP_V6_ADDR_MASK;
                            c.conditionValue.Anonymous.v6AddrMask = &mut *m;
                            v6_masks.push(m);
                        }
                    }
                }
            }
            conds.push(c);
        }

        let mut filter: FWPM_FILTER0 = zeroed();
        filter.displayData.name = name.as_mut_ptr();
        filter.layerKey = spec.layer.key();
        filter.subLayerKey = sublayer;
        filter.weight.r#type = FWP_UINT8;
        filter.weight.Anonymous.uint8 = spec.weight;
        filter.numFilterConditions = conds.len() as u32;
        filter.filterCondition = if conds.is_empty() { null_mut() } else { conds.as_mut_ptr() };
        filter.action.r#type = if spec.permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK };
        let mut id = 0u64;
        let rc = FwpmFilterAdd0(self.handle, &filter, null_mut(), &mut id);
        drop((blobs, v4_masks, v6_masks));
        check(&format!("adding filter `{}`", spec.name), rc)?;
        Ok(id)
    }

    /// Starts delivering classify events to `tx`. Drops are always reported;
    /// allows only while `set_allow_events(true)` is in effect.
    pub fn subscribe(&mut self, tx: SyncSender<NetEvent>) -> Result<(), String> {
        unsafe {
            let mut on: FWP_VALUE0 = zeroed();
            on.r#type = FWP_UINT32;
            on.Anonymous.uint32 = 1;
            check(
                "enabling net events",
                FwpmEngineSetOption0(self.control, FWPM_ENGINE_COLLECT_NET_EVENTS, &on),
            )?;
            let subscription: FWPM_NET_EVENT_SUBSCRIPTION0 = zeroed();
            // Leaked on purpose: the callback may fire for as long as the
            // process lives.
            let context = Box::into_raw(Box::new(tx));
            check(
                "subscribing to net events",
                FwpmNetEventSubscribe1(
                    self.control,
                    &subscription,
                    Some(on_net_event),
                    context as *const core::ffi::c_void,
                    &mut self.events,
                ),
            )
        }
    }

    /// Asks the engine to also report permitted connections (learning mode).
    ///
    /// The keyword mask is one machine-wide setting shared with every other
    /// WFP tool, so only our own bit is touched, and it is only cleared if
    /// this process was the one that set it.
    pub fn set_allow_events(&mut self, enabled: bool) -> Result<(), String> {
        const ALLOW: u32 = FWPM_NET_EVENT_KEYWORD_CLASSIFY_ALLOW;
        unsafe {
            let mut current = 0u32;
            let mut got: *mut FWP_VALUE0 = null_mut();
            if FwpmEngineGetOption0(self.control, FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS, &mut got) == 0
                && !got.is_null()
            {
                if (*got).r#type == FWP_UINT32 {
                    current = (*got).Anonymous.uint32;
                }
                FwpmFreeMemory0(&mut got as *mut _ as *mut *mut core::ffi::c_void);
            }
            let wanted = if enabled {
                if current & ALLOW == 0 {
                    self.allow_events_ours = true;
                }
                current | ALLOW
            } else if std::mem::take(&mut self.allow_events_ours) {
                current & !ALLOW
            } else {
                current
            };
            if wanted == current {
                return Ok(());
            }
            let mut v: FWP_VALUE0 = zeroed();
            v.r#type = FWP_UINT32;
            v.Anonymous.uint32 = wanted;
            check(
                "setting net event keywords",
                FwpmEngineSetOption0(self.control, FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS, &v),
            )
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        unsafe {
            if !self.events.is_null() {
                FwpmNetEventUnsubscribe0(self.control, self.events);
            }
            let _ = self.set_allow_events(false);
            FwpmEngineClose0(self.control);
            // Closing a dynamic session removes the sublayer and all filters.
            FwpmEngineClose0(self.handle);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Rule, Source};

    fn rule(path: &str, service: Option<&str>, inbound: bool) -> Rule {
        Rule { path: path.into(), service: service.map(Into::into), inbound, source: Source::Manual, added: 0, exact: false, scope: None }
    }

    fn remote_nets(spec: &FilterSpec) -> Vec<Net> {
        spec.conds.iter().filter_map(|c| if let Cond::RemoteNet(n) = c { Some(*n) } else { None }).collect()
    }

    #[test]
    fn the_kernel_reaches_only_the_local_network() {
        let mut anywhere = rule(&svchost(), Some("Dnscache"), false);
        anywhere.scope = Some(config::Scope::Any);
        let mut local_app = rule(&svchost(), Some("LanmanWorkstation"), true);
        local_app.scope = Some(config::Scope::Local);
        let cfg = Config { mode: Mode::Normal, rules: vec![rule(SYSTEM_APP, None, true), anywhere, local_app], ..Config::default() };
        let (specs, warnings) = build_policy(&cfg);
        assert!(warnings.is_empty(), "{warnings:?}");
        let apps: Vec<_> = specs.iter().filter(|s| s.weight == W_APP).collect();
        // System and the local service: 2 outbound and 2 inbound each; Dnscache: 2 outbound.
        assert_eq!(apps.len(), 10);
        let private = Net::parse("192.168.0.0/16").unwrap();
        let link_local_v6 = Net::parse("fe80::/10").unwrap();
        for spec in &apps {
            let nets = remote_nets(spec);
            if spec.name.contains("Dnscache") {
                assert!(nets.is_empty(), "{}: a rule for anywhere has no address condition", spec.name);
                continue;
            }
            let v6 = matches!(spec.layer, Layer::ConnectV6 | Layer::AcceptV6);
            assert!(!nets.is_empty(), "{}", spec.name);
            assert!(nets.iter().all(|n| n.addr.is_ipv6() == v6), "{}: {nets:?}", spec.name);
            assert!(nets.contains(if v6 { &link_local_v6 } else { &private }), "{}: {nets:?}", spec.name);
            // Nothing that would open the internet again.
            for public in ["1.1.1.1", "2606:4700:4700::1111"] {
                assert!(!nets.iter().any(|n| n.contains(public.parse().unwrap())), "{}: {nets:?}", spec.name);
            }
        }
    }

    #[test]
    fn local_only_rules_stay_local_while_learning() {
        let mut anywhere = rule(&svchost(), Some("Dnscache"), false);
        anywhere.scope = Some(config::Scope::Any);
        let mut local_app = rule(&svchost(), Some("LanmanWorkstation"), false);
        local_app.scope = Some(config::Scope::Local);
        let rules = vec![rule(SYSTEM_APP, None, true), anywhere, local_app];
        let blocks_of = |mode| {
            let (specs, warnings) = build_policy(&Config { mode, rules: rules.clone(), ..Config::default() });
            assert!(warnings.is_empty(), "{warnings:?}");
            specs.into_iter().filter(|s| s.weight == W_LOCAL_ONLY).collect::<Vec<_>>()
        };

        // Outside learning the default block already stops the rest.
        assert!(blocks_of(Mode::Normal).is_empty());

        // Learning: System and the local service are blocked on both outbound
        // layers, by program (and service) alone, under the rules' permits
        // and over learning's catch-all; the rule for anywhere gets nothing.
        let blocks = blocks_of(Mode::Learning);
        assert_eq!(blocks.len(), 4, "{blocks:?}");
        let system = Cond::App(app_id(SYSTEM_APP).unwrap());
        for b in &blocks {
            assert!(!b.permit && !b.layer.is_inbound(), "{}", b.name);
            assert!(remote_nets(b).is_empty(), "{}: blocks everywhere, the permit carves out the local network", b.name);
            assert!(!b.name.contains("Dnscache"), "{}", b.name);
            if b.name.contains("LanmanWorkstation") {
                assert!(b.conds.iter().any(|c| matches!(c, Cond::UserSd(_))), "{}: limited to the service", b.name);
            } else {
                assert_eq!(b.conds, std::slice::from_ref(&system), "{}", b.name);
            }
        }
        // With a rule for System, the stand-in below is not wanted.
        assert!(!build_policy(&Config { mode: Mode::Learning, rules: rules.clone(), ..Config::default() })
            .0
            .iter()
            .any(|s| s.name.starts_with("Phoswire: learning (System")));
    }

    #[test]
    fn local_only_and_paranoid_mode_together_while_learning() {
        let rundll = format!(r"{}\System32\rundll32.exe", win::windows_dir());
        let ps = format!(r"{}\System32\WindowsPowerShell\v1.0\powershell.exe", win::windows_dir());
        let rundll_id = Cond::App(app_id(&rundll).unwrap());
        let ps_id = Cond::App(app_id(&ps).unwrap());
        // Allowed by hand for the local network only.
        let mut manual_local = rule(&rundll, None, false);
        manual_local.scope = Some(config::Scope::Local);
        // Learned, and limited to the local network.
        let mut learned_local = rule(&ps, None, false);
        learned_local.source = Source::Learned;
        learned_local.scope = Some(config::Scope::Local);
        let has = |s: &FilterSpec, id: &Cond| s.conds.contains(id);

        // Paranoid mode on: the manual rule reaches the local network only,
        // and everything else of it is stopped by the local-only block,
        // which comes before the paranoid block. The suspended rule makes
        // no filters at all; the paranoid block stops that tool everywhere.
        let cfg = Config {
            mode: Mode::Learning,
            paranoid: true,
            rules: vec![manual_local.clone(), learned_local.clone()],
            ..Config::default()
        };
        let (specs, warnings) = build_policy(&cfg);
        assert!(warnings.is_empty(), "{warnings:?}");
        for layer in Layer::OUTBOUND {
            let in_layer: Vec<_> = specs.iter().filter(|s| s.layer == layer).collect();
            let permit = in_layer.iter().find(|s| s.weight == W_APP && has(s, &rundll_id)).expect("the manual rule");
            assert!(permit.permit && !remote_nets(permit).is_empty(), "{}", permit.name);
            let local_block = in_layer.iter().find(|s| s.weight == W_LOCAL_ONLY && has(s, &rundll_id)).expect("a local-only block");
            assert!(!local_block.permit && remote_nets(local_block).is_empty(), "{}", local_block.name);
            let paranoid = in_layer.iter().find(|s| s.weight == W_PARANOID).expect("the paranoid block");
            assert!(!paranoid.permit && has(paranoid, &rundll_id) && has(paranoid, &ps_id));
            assert!(paranoid.weight < local_block.weight && local_block.weight < permit.weight);
            assert!(
                !in_layer.iter().any(|s| has(s, &ps_id) && s.weight != W_PARANOID),
                "a suspended rule must make no filters"
            );
            // Nothing above the paranoid block lets either tool out unasked:
            // the only permit naming one is the manual rule's local one.
            let permits: Vec<_> =
                in_layer.iter().filter(|s| s.permit && (has(s, &rundll_id) || has(s, &ps_id))).collect();
            assert_eq!(permits.len(), 1, "{permits:?}");
        }

        // Paranoid mode off: a learned rule for an abused tool reaches anywhere
        // by default, and gets no local-only block; one limited by hand does.
        let mut learned_any = learned_local.clone();
        learned_any.scope = None;
        let cfg = Config { mode: Mode::Learning, rules: vec![manual_local, learned_any], ..Config::default() };
        let (specs, _) = build_policy(&cfg);
        assert!(!specs.iter().any(|s| s.weight == W_PARANOID));
        let blocks: Vec<_> =
            specs.iter().filter(|s| s.weight == W_LOCAL_ONLY && !s.name.starts_with("Phoswire: learning (System")).collect();
        assert_eq!(blocks.len(), 2, "{blocks:?}");
        assert!(blocks.iter().all(|b| has(b, &rundll_id) && !has(b, &ps_id)));
        let ps_permits: Vec<_> = specs.iter().filter(|s| s.weight == W_APP && has(s, &ps_id)).collect();
        assert_eq!(ps_permits.len(), 2);
        assert!(ps_permits.iter().all(|s| remote_nets(s).is_empty()), "learned with no limit: anywhere");
    }

    #[test]
    fn the_kernel_stays_local_while_learning_before_it_has_a_rule() {
        let (specs, warnings) = build_policy(&Config { mode: Mode::Learning, ..Config::default() });
        assert!(warnings.is_empty(), "{warnings:?}");
        let system = Cond::App(app_id(SYSTEM_APP).unwrap());
        let ours: Vec<_> = specs.iter().filter(|s| s.conds.first() == Some(&system)).collect();
        assert_eq!(ours.len(), 4, "{ours:?}");
        for layer in Layer::OUTBOUND {
            let block = ours.iter().find(|s| s.layer == layer && !s.permit).expect("a block");
            let permit = ours.iter().find(|s| s.layer == layer && s.permit).expect("a permit");
            assert_eq!(block.conds, std::slice::from_ref(&system));
            assert!(W_LEARN < block.weight && block.weight < permit.weight && permit.weight < W_APP);
            let nets = remote_nets(permit);
            let v6 = layer == Layer::ConnectV6;
            assert!(!nets.is_empty() && nets.iter().all(|n| n.addr.is_ipv6() == v6), "{nets:?}");
            for public in ["1.1.1.1", "2606:4700:4700::1111"] {
                assert!(!nets.iter().any(|n| n.contains(public.parse().unwrap())), "{nets:?}");
            }
        }
        // A rule for anywhere, added by hand, is respected.
        let mut anywhere = rule(SYSTEM_APP, None, false);
        anywhere.scope = Some(config::Scope::Any);
        let (specs, _) = build_policy(&Config { mode: Mode::Learning, rules: vec![anywhere], ..Config::default() });
        assert!(specs.iter().all(|s| s.permit || s.conds.first() != Some(&system)));
    }

    #[test]
    fn paranoid_mode_blocks_abused_tools_while_learning() {
        let ps = format!(r"{}\System32\WindowsPowerShell\v1.0\powershell.exe", win::windows_dir());
        let rundll = format!(r"{}\System32\rundll32.exe", win::windows_dir());
        let mut learned = rule(&ps, None, false);
        learned.source = Source::Learned;
        let manual = rule(&rundll, None, false);
        let cfg = |mode, paranoid| Config { mode, paranoid, rules: vec![learned.clone(), manual.clone()], ..Config::default() };
        let named = |specs: &[FilterSpec], path: &str| {
            specs.iter().filter(|s| s.weight == W_APP && s.name.eq_ignore_ascii_case(&format!("Phoswire: {path}"))).count()
        };
        let paranoid_blocks = |specs: &[FilterSpec]| specs.iter().filter(|s| s.weight == W_PARANOID).cloned().collect::<Vec<_>>();

        // Off: both rules in force, nothing extra.
        let (specs, _) = build_policy(&cfg(Mode::Learning, false));
        assert_eq!((named(&specs, &ps), named(&specs, &rundll)), (2, 2));
        assert!(paranoid_blocks(&specs).is_empty());

        // On, learning: the learned rule is suspended, the manual one stays,
        // and the tools are blocked above the catch-all, below the rules.
        let (specs, warnings) = build_policy(&cfg(Mode::Learning, true));
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!((named(&specs, &ps), named(&specs, &rundll)), (0, 2));
        let blocks = paranoid_blocks(&specs);
        assert_eq!(blocks.len(), 2);
        let ps_id = Cond::App(app_id(&ps).unwrap());
        for b in &blocks {
            assert!(!b.permit && !b.layer.is_inbound());
            assert!(b.conds.contains(&ps_id), "powershell.exe is not blocked");
            assert!(b.conds.iter().all(|c| matches!(c, Cond::App(_))));
        }

        // On, normal: the default block does the job; no extra filters.
        let (specs, _) = build_policy(&cfg(Mode::Normal, true));
        assert!(paranoid_blocks(&specs).is_empty());
        assert_eq!((named(&specs, &ps), named(&specs, &rundll)), (0, 2));
    }

    #[test]
    fn onlink_prefixes_widen_the_local_network_within_reason() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let onlink = [
            (ip("192.168.1.20"), 24),   // already private
            (ip("203.0.113.7"), 24),    // a LAN on public addresses
            (ip("203.0.113.9"), 24),    // the same network again
            (ip("2001:db8:1:2::5"), 64), // a global IPv6 LAN
            (ip("198.51.100.1"), 4),    // absurdly broad: ignored
            (ip("2001:db8::1"), 16),    // likewise
            (ip("fe80::1"), 64),        // already link-local
        ];
        let nets = local_nets_with(&onlink);
        let extra: Vec<String> = nets[LOCAL_NETS.len()..].iter().map(|n| n.to_string()).collect();
        assert_eq!(extra, ["203.0.113.0/24", "2001:db8:1:2::/64"]);
        assert!(is_local(ip("10.1.2.3")) && is_local(ip("fe80::1")) && is_local(ip("255.255.255.255")));
        assert!(!is_local(ip("1.1.1.1")));
        // Carrier-grade NAT is the provider's network, not ours.
        assert!(!local_nets_with(&[]).iter().any(|n| n.contains(ip("100.64.0.1"))));
        // On a real machine: whatever this machine is on counts.
        for (addr, prefix) in win::onlink_prefixes() {
            if prefix >= if addr.is_ipv4() { MIN_ONLINK_V4 } else { MIN_ONLINK_V6 } {
                assert!(is_local(addr), "{addr}/{prefix}");
            }
        }
    }

    /// Needs an elevated prompt, a working internet connection, and the
    /// Phoswire service stopped (it owns the sublayer):
    /// `cargo test --lib local_scope -- --ignored --nocapture`.
    /// Whitelists this test binary for the local network only and checks it
    /// can no longer reach a public address, then for anywhere and checks
    /// it can; in normal mode and while learning.
    #[test]
    #[ignore]
    fn local_scope_keeps_a_program_off_the_internet() {
        use std::net::{SocketAddr, TcpStream};
        use std::time::Duration;
        let target: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let reach = || TcpStream::connect_timeout(&target, Duration::from_secs(3)).is_ok();
        let mut engine = Engine::open().expect("run elevated, with the service stopped");
        let me = std::env::current_exe().unwrap().to_string_lossy().into_owned();
        let policy = |mode, scope| {
            let mut r = rule(&me, None, false);
            r.scope = Some(scope);
            build_policy(&Config { mode, rules: vec![r], ..Config::default() }).0
        };
        for mode in [Mode::Normal, Mode::Learning] {
            engine.apply(&policy(mode, config::Scope::Local)).unwrap();
            assert!(!reach(), "{mode}: a local-only rule should not reach {target}");
            engine.apply(&policy(mode, config::Scope::Any)).unwrap();
            assert!(reach(), "{mode}: a rule for anywhere should reach {target}");
        }
    }

    /// Needs an elevated prompt, a working internet connection, and the
    /// Phoswire service stopped (it owns the sublayer):
    /// `cargo test --lib paranoid_learning -- --ignored --nocapture`.
    /// In learning mode, PowerShell reaches a public address with paranoid
    /// mode off, and does not with it on.
    #[test]
    #[ignore]
    fn paranoid_learning_keeps_powershell_off_the_network() {
        let reach = || {
            std::process::Command::new(format!(r"{}\System32\WindowsPowerShell\v1.0\powershell.exe", win::windows_dir()))
                .args([
                    "-NoProfile",
                    "-Command",
                    // A blocked connection makes `Wait` throw rather than return false.
                    "$c = New-Object Net.Sockets.TcpClient; \
                     try { if ($c.ConnectAsync('1.1.1.1', 443).Wait(3000) -and $c.Connected) { exit 0 } } catch {}; exit 1",
                ])
                .status()
                .is_ok_and(|s| s.success())
        };
        let mut engine = Engine::open().expect("run elevated, with the service stopped");
        let policy = |paranoid| build_policy(&Config { mode: Mode::Learning, paranoid, ..Config::default() }).0;
        engine.apply(&policy(false)).unwrap();
        assert!(reach(), "learning should let PowerShell through with paranoid mode off");
        engine.apply(&policy(true)).unwrap();
        assert!(!reach(), "paranoid mode should block PowerShell while learning");
    }

    fn svchost() -> String {
        win::system_svchost()
    }

    #[test]
    fn disabled_installs_nothing() {
        let (specs, warnings) = build_policy(&Config { mode: Mode::Disabled, rules: vec![rule(&svchost(), None, true)], ..Config::default() });
        assert!(specs.is_empty() && warnings.is_empty());
    }

    #[test]
    fn normal_blocks_every_layer_by_default() {
        let (specs, warnings) = build_policy(&Config { mode: Mode::Normal, ..Config::default() });
        assert!(warnings.is_empty(), "{warnings:?}");
        for layer in Layer::ALL {
            let blocks: Vec<_> = specs.iter().filter(|s| s.layer == layer && !s.permit).collect();
            assert_eq!(blocks.len(), 1);
            assert!(blocks[0].conds.is_empty());
            // Every unconditional permit would defeat the block.
            assert!(specs.iter().all(|s| !(s.layer == layer && s.permit && s.conds.is_empty())));
            // The block must be the lowest-weight filter in its layer.
            assert!(specs.iter().filter(|s| s.layer == layer && s.permit).all(|s| s.weight > blocks[0].weight));
        }
    }

    #[test]
    fn services_acting_as_a_user_get_web_access_unless_paranoid() {
        let permits = |mode, paranoid| {
            let (specs, warnings) = build_policy(&Config { mode, paranoid, ..Config::default() });
            assert!(warnings.is_empty(), "{warnings:?}");
            specs.into_iter().filter(|s| s.weight == W_USER_SERVICES).collect::<Vec<_>>()
        };
        let on = permits(Mode::Normal, false);
        assert_eq!(on.iter().map(|s| s.layer).collect::<Vec<_>>(), Layer::OUTBOUND);
        let want = [
            Cond::App(app_id(&svchost()).unwrap()),
            Cond::UserSd(win::signed_in_user_sd().unwrap()),
            Cond::Protocol(IPPROTO_TCP),
            Cond::RemotePort(80),
            Cond::RemotePort(443),
        ];
        assert!(on.iter().all(|s| s.permit && s.conds == want));
        assert!(permits(Mode::Normal, true).is_empty(), "paranoid mode leaves it out");
        assert!(permits(Mode::Disabled, false).is_empty());
    }

    #[test]
    fn update_services_are_allowed_without_any_rule() {
        for (mode, paranoid) in [(Mode::Normal, false), (Mode::Normal, true), (Mode::Learning, false)] {
            let (specs, warnings) = build_policy(&Config { mode, paranoid, ..Config::default() });
            assert!(warnings.is_empty(), "{warnings:?}");
            let updates: Vec<_> = specs.iter().filter(|s| s.name.starts_with("Phoswire: Windows Update")).collect();
            assert_eq!(updates.len(), 6);
            for service in ["wuauserv", "UsoSvc", "DoSvc"] {
                let want = [
                    Cond::App(app_id(&svchost()).unwrap()),
                    Cond::UserSd(win::service_sd(service).unwrap()),
                    Cond::Protocol(IPPROTO_TCP),
                    Cond::RemotePort(80),
                    Cond::RemotePort(443),
                ];
                let layers: Vec<_> = updates.iter().filter(|s| s.permit && s.conds == want).map(|s| s.layer).collect();
                assert_eq!(layers, Layer::OUTBOUND, "{service}");
            }
            // BITS works for any program, so it is never allowed by itself.
            let bits = Cond::UserSd(win::service_sd("BITS").unwrap());
            assert!(!specs.iter().any(|s| s.conds.contains(&bits)));
        }
    }

    #[test]
    fn only_the_time_service_may_sync_the_clock_without_a_rule() {
        let want = [
            Cond::App(app_id(&svchost()).unwrap()),
            Cond::UserSd(win::service_sd("W32Time").unwrap()),
            Cond::Protocol(IPPROTO_UDP),
            Cond::RemotePort(123),
        ];
        for paranoid in [false, true] {
            let (specs, warnings) = build_policy(&Config { paranoid, ..Config::default() });
            assert!(warnings.is_empty(), "{warnings:?}");
            let ntp: Vec<_> = specs.iter().filter(|s| s.conds.contains(&Cond::RemotePort(123))).collect();
            assert_eq!(ntp.iter().map(|s| s.layer).collect::<Vec<_>>(), Layer::OUTBOUND);
            assert!(ntp.iter().all(|s| s.permit && s.conds == want));
        }
    }

    #[test]
    fn learning_opens_outbound_but_not_inbound() {
        let (specs, _) = build_policy(&Config { mode: Mode::Learning, ..Config::default() });
        for layer in Layer::ALL {
            let open = specs.iter().any(|s| s.layer == layer && s.permit && s.conds.is_empty());
            let blocked = specs.iter().any(|s| s.layer == layer && !s.permit && s.conds.is_empty());
            assert_eq!(open, !layer.is_inbound());
            assert_eq!(blocked, layer.is_inbound());
        }
    }

    #[test]
    fn rules_become_app_filters() {
        let cfg = Config {
            mode: Mode::Normal,
            rules: vec![
                rule(&svchost(), Some("Dnscache"), false),
                rule(&svchost(), None, true),
                rule(r"C:\does\not\exist.exe", None, false),
                rule(SYSTEM_APP, None, false),
                rule(&svchost(), Some("NoSuchServicePhoswireTest"), false),
            ],
            ..Config::default()
        };
        let (specs, warnings) = build_policy(&cfg);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("NoSuchServicePhoswireTest"), "{warnings:?}");
        let apps: Vec<_> = specs.iter().filter(|s| s.weight == W_APP).collect();
        // service rule: 2 outbound; inbound rule: 2 + 2; missing file: 2; System: 2
        assert_eq!(apps.len(), 10);
        assert_eq!(apps.iter().filter(|s| s.layer.is_inbound()).count(), 2);
        assert_eq!(apps.iter().filter(|s| s.conds.iter().any(|c| matches!(c, Cond::UserSd(_)))).count(), 2);
    }

    #[test]
    fn a_missing_file_keeps_its_filter() {
        // While an update has the file out of the way, the rule must still
        // produce the very filter it will need once the file is back.
        let missing = r"C:\Windows\System32\phoswire-no-such-file.exe";
        assert!(app_id(missing).is_err());
        let (specs, warnings) = build_policy(&Config { mode: Mode::Normal, rules: vec![rule(missing, None, false)], ..Config::default() });
        assert!(warnings.is_empty(), "{warnings:?}");
        let want = Cond::App(wide(&win::dos_to_nt(missing).unwrap()).iter().flat_map(|c| c.to_le_bytes()).collect());
        assert_eq!(specs.iter().filter(|s| s.weight == W_APP && s.conds == [want.clone()]).count(), 2);
        // Building twice gives the same filters, so a refresh changes nothing.
        let (again, _) = build_policy(&Config { mode: Mode::Normal, rules: vec![rule(missing, None, false)], ..Config::default() });
        assert_eq!(specs, again);
    }

    #[test]
    fn version_patterns_cover_every_installed_version() {
        let pattern = r"C:\ProgramData\Microsoft\Windows Defender\Platform\*\MsMpEng.exe";
        let Ok((versions, _)) = config::expand_pattern(pattern) else {
            eprintln!("no Defender platform folder here; skipped");
            return;
        };
        assert!(win::pattern_protected(pattern));
        assert!(win::path_protected(pattern));
        let (specs, warnings) = build_policy(&Config { mode: Mode::Normal, rules: vec![rule(pattern, None, false)], ..Config::default() });
        assert!(warnings.is_empty(), "{warnings:?}");
        let apps: Vec<_> = specs.iter().filter(|s| s.weight == W_APP).collect();
        if versions.is_empty() {
            assert!(apps.is_empty());
            return;
        }
        assert_eq!(apps.len(), 2);
        for spec in apps {
            assert_eq!(spec.conds.iter().filter(|c| matches!(c, Cond::App(_))).count(), versions.len());
        }
    }

    #[test]
    fn version_patterns_where_users_can_add_folders_are_refused() {
        let user_dir = std::env::temp_dir();
        let pattern = format!(r"{}\*\app.exe", user_dir.display());
        assert!(!win::pattern_protected(&pattern));
        assert!(!win::pattern_protected(&format!(r"{}\*\app.exe", win::program_data())));
        let (specs, warnings) = build_policy(&Config { mode: Mode::Normal, rules: vec![rule(&pattern, None, false)], ..Config::default() });
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(specs.iter().all(|s| s.weight != W_APP));
    }

    #[test]
    fn app_id_is_a_device_path() {
        let id = app_id(&svchost()).unwrap();
        let units: Vec<u16> = id.chunks(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect();
        let nt = String::from_utf16_lossy(&units[..units.len() - 1]);
        assert!(nt.starts_with(r"\device\"), "{nt}");
        assert!(crate::win::nt_to_dos(&nt).eq_ignore_ascii_case(&svchost()), "{nt}");
        // The no-file-access fallback must produce the identical id.
        assert_eq!(win::dos_to_nt(&svchost()).unwrap(), nt);
    }

    #[test]
    fn paths_without_a_drive_letter_need_no_file_access() {
        let utf16 = |s: &str| -> Vec<u8> { wide(s).iter().flat_map(|c| c.to_le_bytes()).collect() };
        assert_eq!(app_id(r"\\Server\Share\App.exe").unwrap(), utf16(r"\device\mup\server\share\app.exe"));
        assert_eq!(app_id(r"\Device\Mup\server\share\app.exe").unwrap(), utf16(r"\device\mup\server\share\app.exe"));
        assert_eq!(win::device_path(r"C:\Windows\notepad.exe"), None);
        assert_eq!(win::device_path(r"\\?\C:\Windows\notepad.exe"), None);
    }

    #[test]
    fn only_the_real_svchost_is_a_service_host() {
        assert!(win::is_svchost(&svchost().to_uppercase()));
        assert!(!win::is_svchost(r"C:\Users\someone\svchost.exe"));
        assert!(win::path_protected(&svchost()));
        assert!(win::path_protected(SYSTEM_APP));
        assert!(!win::path_protected(r"C:\Users\someone\AppData\Local\app\app.exe"));
    }

    #[test]
    fn system_folders_do_not_come_from_the_environment() {
        // Agree with the environment on an ordinary machine...
        let env = |name: &str| std::env::var(name).unwrap();
        assert!(win::program_files().eq_ignore_ascii_case(&env("ProgramW6432")));
        assert!(win::program_data().eq_ignore_ascii_case(&env("ProgramData")));
        assert!(win::windows_dir().eq_ignore_ascii_case(&env("SystemRoot")));
        // ...but are not taken from it.
        std::env::set_var("ProgramData", r"C:\Users\Public\elsewhere");
        assert!(!Config::dir().starts_with(r"C:\Users\Public"));
    }

    #[test]
    fn permissions_decide_whether_a_path_is_protected() {
        let open = |sddl: &str| unsafe {
            let mut sd = win::sddl_to_sd(sddl).unwrap();
            let (mut present, mut dacl, mut defaulted) = (0, null_mut(), 0);
            let ok = windows_sys::Win32::Security::GetSecurityDescriptorDacl(
                sd.as_mut_ptr().cast(),
                &mut present,
                &mut dacl,
                &mut defaulted,
            );
            assert!(ok != 0 && present != 0);
            win::dacl_open_to_unprivileged(dacl)
        };
        // Program Files as installed: users may read and run, nothing more.
        assert!(!open("D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)"));
        // Entries that only describe what new children inherit do not count.
        assert!(!open("D:(A;;FA;;;BA)(A;OICIIO;GA;;;CO)(A;;0x1200a9;;;BU)"));
        // C:\Windows\Temp: users may create files.
        assert!(open("D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x100026;;;BU)"));
        // A badly installed application: users may modify.
        assert!(open("D:(A;;FA;;;BA)(A;;0x1301bf;;;AU)"));
        assert!(open("D:(A;;FA;;;BA)(A;;GA;;;WD)"));
    }

    #[test]
    fn dhcp_is_limited_to_the_dhcp_service() {
        let (specs, _) = build_policy(&Config { mode: Mode::Normal, ..Config::default() });
        let dhcp: Vec<_> = specs.iter().filter(|s| s.name.contains("DHCP")).collect();
        assert_eq!(dhcp.len(), 4);
        for spec in dhcp {
            assert!(spec.conds.iter().any(|c| matches!(c, Cond::App(_))), "{}", spec.name);
            assert!(spec.conds.iter().any(|c| matches!(c, Cond::UserSd(_))), "{}", spec.name);
        }
    }

    #[test]
    fn ownership_check_tells_system_files_from_missing_ones() {
        assert!(win::path_owner_trusted(std::path::Path::new(win::program_data())));
        assert!(!win::path_owner_trusted(std::path::Path::new(r"C:\no\such\phoswire\file")));
    }

    #[test]
    fn old_configs_and_requests_still_parse() {
        let cfg: Config = serde_json::from_str(r#"{"mode":"learning","rules":[]}"#).unwrap();
        assert!(cfg.mode == Mode::Learning && cfg.learning_until.is_none());
        let req: crate::ipc::Request = serde_json::from_str(r#"{"cmd":"set_mode","mode":"normal"}"#).unwrap();
        assert!(matches!(req, crate::ipc::Request::SetMode { hours: None, .. }));
    }

    #[test]
    fn blocklist_filters_only_block_outbound() {
        let nets: Vec<Net> = ["5.188.10.0/23", "1.2.3.4", "2a0b:4340::/32"]
            .iter()
            .map(|s| Net::parse(s).unwrap())
            .collect();
        let specs = build_blocklist(&nets);
        assert_eq!(specs.len(), 3);
        for (spec, net) in specs.iter().zip(&nets) {
            assert!(!spec.permit, "{}", spec.name);
            assert!(!spec.layer.is_inbound());
            assert_eq!(spec.layer == Layer::ConnectV6, net.addr.is_ipv6());
            assert_eq!(spec.conds, [Cond::RemoteNet(*net)]);
        }
        assert!(build_blocklist(&[]).is_empty());
    }

    /// Needs an elevated prompt and a working internet connection:
    /// `cargo test --lib blocklist_beats -- --ignored --nocapture`.
    /// Whitelists this test binary, then blocks a public address and checks
    /// the whitelist no longer gets it through.
    #[test]
    #[ignore]
    fn blocklist_beats_an_app_permit() {
        use std::net::{SocketAddr, TcpStream};
        use std::time::Duration;
        let target: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let reach = || TcpStream::connect_timeout(&target, Duration::from_secs(3)).is_ok();
        let mut engine = Engine::open().expect("run elevated");
        let me = app_id(&std::env::current_exe().unwrap().to_string_lossy()).unwrap();
        let mut specs: Vec<FilterSpec> = Layer::OUTBOUND
            .iter()
            .map(|&l| FilterSpec::permit("Phoswire test: me", l, W_APP, vec![Cond::App(me.clone())]))
            .collect();
        specs.extend(Layer::OUTBOUND.iter().map(|&layer| FilterSpec {
            name: "Phoswire test: default block".into(),
            layer,
            permit: false,
            weight: W_BLOCK,
            conds: vec![],
        }));
        engine.apply(&specs).unwrap();
        assert!(reach(), "the whitelisted test binary should reach {target}");
        let list = build_blocklist(&[Net::parse("1.1.1.1").unwrap()]);
        engine.apply_blocklist(&list).unwrap();
        assert!(!engine.blocklist_missing());
        assert!(!reach(), "the blocklist should have overridden the app permit");
        engine.apply_blocklist(&[]).unwrap();
        assert!(reach(), "removing the blocklist should restore access");
    }

    #[test]
    fn the_download_permit_is_narrow() {
        let specs = fetch_permit(vec![1, 2], vec![3, 4]);
        assert_eq!(specs.len(), 2);
        for spec in &specs {
            assert!(spec.permit && !spec.layer.is_inbound());
            for want in [Cond::App(vec![1, 2]), Cond::UserSd(vec![3, 4]), Cond::Protocol(IPPROTO_TCP), Cond::RemotePort(443)] {
                assert!(spec.conds.contains(&want), "{want:?}");
            }
            assert_eq!(spec.conds.len(), 4);
        }
    }

    /// Needs an elevated prompt and internet access:
    /// `cargo test --lib download_permit_opens -- --ignored --nocapture`.
    /// With everything blocked, the permit lets this binary download over
    /// HTTPS, and nothing once it is removed.
    #[test]
    #[ignore]
    fn download_permit_opens_https_only_while_installed() {
        let mut engine = Engine::open().expect("run elevated");
        let block: Vec<FilterSpec> = Layer::OUTBOUND
            .iter()
            .map(|&layer| FilterSpec { name: "Phoswire test: default block".into(), layer, permit: false, weight: W_BLOCK, conds: vec![] })
            .collect();
        engine.apply(&block).unwrap();
        let fetch = || crate::fetch::get("https://example.com/", 1 << 20);
        assert!(fetch().is_err(), "everything should be blocked");
        let me = app_id(&std::env::current_exe().unwrap().to_string_lossy()).unwrap();
        engine.set_fetch_permit(&fetch_permit(me, win::own_user_sd().unwrap())).unwrap();
        fetch().expect("the permit should let the download through");
        engine.set_fetch_permit(&[]).unwrap();
        assert!(fetch().is_err(), "removing the permit should block again");
    }

    /// Needs an elevated prompt: `cargo test --lib blocklist_scale -- --ignored --nocapture`.
    /// Reports how long installing and replacing a large blocklist takes.
    #[test]
    #[ignore]
    fn blocklist_scale() {
        let mut engine = Engine::open().expect("run elevated");
        for n in [5_000u32, 20_000, crate::blocklist::MAX_ENTRIES as u32] {
            // 11.x.y.0/24: public space nobody will be using during a test.
            let nets: Vec<Net> = (0..n)
                .map(|i| Net::new(IpAddr::V4(Ipv4Addr::from(0x0b00_0000 | (i << 8))), 24).unwrap())
                .collect();
            let specs = build_blocklist(&nets);
            let t = std::time::Instant::now();
            engine.apply_blocklist(&specs).unwrap();
            let install = t.elapsed();
            let t = std::time::Instant::now();
            engine.reinstall_blocklist().unwrap();
            println!("{n} entries: installed in {install:?}, replaced in {:?}", t.elapsed());
            let t = std::time::Instant::now();
            assert!(!engine.blocklist_missing());
            println!("  missing check: {:?}", t.elapsed());
            assert_eq!(engine.blocklist_count(), n as usize);
        }
    }

    #[test]
    fn service_sd_resolves() {
        assert!(win::service_sd("Dnscache").unwrap().len() > 20);
    }

    #[test]
    fn port_owner_lookup_finds_our_own_sockets() {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = std::net::UdpSocket::bind("[::1]:0").unwrap();
        let me = std::process::id();
        assert_eq!(win::pid_for_port(6, false, tcp.local_addr().unwrap().port()), Some(me));
        assert_eq!(win::pid_for_port(17, true, udp.local_addr().unwrap().port()), Some(me));
        assert!(win::services_by_pid().values().flatten().any(|s| s.eq_ignore_ascii_case("Dnscache")));

        // Holding a UDP socket, even one bound to every interface, is not
        // network use: the socket poller must not report (and so whitelist) us.
        let _any = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        assert!(!win::network_pids().contains(&me));
        let exe = std::env::current_exe().unwrap();
        assert!(win::process_path(me).unwrap().eq_ignore_ascii_case(&exe.to_string_lossy()));
        assert_eq!(win::process_path(4).as_deref(), Some(SYSTEM_APP));
    }
}
