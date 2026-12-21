//! Control channel between the CLI and the service: one JSON line each way
//! over a named pipe that only SYSTEM and Administrators may open.
//!
//! A second, read-only pipe serves the tray window, which runs without
//! administrator rights: any signed-in user may open it, and it answers only
//! requests that change nothing (`Request::read_only`).

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::mem::zeroed;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
    SECURITY_IDENTIFICATION,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeServerProcessId,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject, INFINITE};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

use crate::config::{BlocklistInfo, Mode, Rule, Scope};
use crate::conns::AppConnections;
use crate::win::{handle_owner_trusted, last_error, process_path, sddl_to_sd, wide};

pub const PIPE_NAME: &str = r"\\.\pipe\phoswire";
pub const VIEW_PIPE_NAME: &str = r"\\.\pipe\phoswire-view";
/// SYSTEM and Administrators only. The owner is set explicitly because
/// clients check it to tell the service from an impostor.
const PIPE_SDDL: &str = "O:BAG:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)";
/// As above, plus read and write (0x12019b: everything in generic read and
/// write except creating further instances of the pipe) for users signed in
/// at the computer.
const VIEW_PIPE_SDDL: &str = "O:BAG:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;IU)";
const MAX_REQUEST: usize = 64 * 1024;
/// How long a client has to send its request once connected, and to take
/// its reply once it is ready. A pipe serves one client at a time, so
/// without these a client that connected and then did nothing (any
/// signed-in user can open the viewer pipe) would keep it from all others.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    Status,
    SetMode {
        mode: Mode,
        /// Learning only: revert to normal after this many hours.
        #[serde(default)]
        hours: Option<u32>,
    },
    Allow {
        path: String,
        service: Option<String>,
        inbound: bool,
        /// Withdraw inbound access from an existing rule.
        #[serde(default)]
        outbound_only: bool,
        /// Trust only this version of a program in a versioned folder.
        #[serde(default)]
        exact: bool,
        /// Limit the rule to the local network, or lift the limit. Left
        /// out, a new rule gets the program's default and an existing one
        /// keeps what it has.
        #[serde(default)]
        scope: Option<Scope>,
    },
    Remove { path: String, service: Option<String> },
    RemoveIndex { index: usize },
    List,
    Blocked,
    ClearBlocked,
    /// The open connections of every whitelisted program.
    Connections,
    /// Add an IP blocklist, replacing any list of the same name: imported
    /// from a file the service reads (`path`), downloaded from `url`, or,
    /// with neither, the built-in list called `name`.
    BlocklistAdd {
        name: String,
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        url: Option<String>,
    },
    /// Download one downloaded list now, or all of them.
    BlocklistUpdate {
        #[serde(default)]
        name: Option<String>,
        /// Accept a copy much smaller or larger than the list in force.
        #[serde(default)]
        force: bool,
    },
    BlocklistRemove { name: String },
    /// Switch paranoid mode on or off (see [`crate::config::Config::paranoid`]).
    SetParanoid { on: bool },
    Blocklists,
    /// Connections stopped by a blocklist since the service started.
    BlocklistHits,
    ClearBlocklistHits,
}

impl Request {
    /// Requests the viewer pipe may answer: they report and change nothing.
    ///
    /// `Blocklists` is not among them although it changes nothing: it names
    /// the files lists were imported from and the URLs they are downloaded
    /// from, which may hold an access key. Only the elevated blocklists
    /// window and `phoswire blocklist list` ask for it.
    pub fn read_only(&self) -> bool {
        matches!(
            self,
            Request::Status | Request::List | Request::Blocked | Request::Connections | Request::BlocklistHits
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Status {
    pub version: String,
    pub mode: Mode,
    /// Unix seconds; set while learning.
    #[serde(default)]
    pub learning_since: Option<u64>,
    #[serde(default)]
    pub learning_until: Option<u64>,
    pub rules: usize,
    pub filters: usize,
    /// IP blocklists imported, and the filters made from them.
    #[serde(default)]
    pub blocklists: usize,
    #[serde(default)]
    pub blocklist_filters: usize,
    pub warnings: Vec<String>,
    /// Shared-host connections seen while learning that could not be tied to
    /// a service and therefore were not whitelisted.
    pub unresolved: Vec<String>,
    /// Built-in tools attackers often use, seen connecting while learning
    /// and deliberately not whitelisted (see [`crate::config::abused_tool`]).
    #[serde(default)]
    pub held: Vec<String>,
    #[serde(default)]
    pub paranoid: bool,
    /// Learned rules paranoid mode holds out of force.
    #[serde(default)]
    pub suspended: usize,
    #[serde(default)]
    pub counters: Counters,
}

/// Diagnostics since the service started.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Counters {
    /// "Connection allowed" events received from WFP.
    pub allow_events: u64,
    /// "Connection dropped" events received from WFP (from any firewall).
    pub drop_events: u64,
    /// Events discarded because they named no application or an unrelated layer.
    pub ignored_events: u64,
    pub learned_from_events: u64,
    pub learned_from_sockets: u64,
    /// Connections a blocklist stopped.
    #[serde(default)]
    pub blocklist_drops: u64,
}

/// A program's attempts to reach one listed address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlocklistHit {
    /// The program, or `?` when WFP did not say.
    pub path: String,
    /// Address and port.
    pub remote: String,
    pub protocol: u8,
    /// Every list the address is on.
    pub lists: Vec<String>,
    pub count: u64,
    /// Unix seconds.
    pub first: u64,
    pub last: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Blocked {
    pub path: String,
    pub inbound: bool,
    pub protocol: u8,
    pub remote: String,
    pub count: u64,
    /// Unix seconds.
    pub last: u64,
    /// The program is whitelisted, but only for the local network, and
    /// this address is outside it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local_only: bool,
    /// `svchost.exe` connecting as a signed-in user, which hides which
    /// service it was. Whose account it was is left out on purpose: any
    /// signed-in user can read this list.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub as_user: bool,
    /// Every address tried, the latest first, up to [`MAX_REMOTES`].
    #[serde(default)]
    pub remotes: Vec<String>,
}

/// A program on this machine that Windows sends its name lookups to. While
/// it is not whitelisted it cannot look anything up, so no program can reach
/// anything by name, and nothing points to the cause.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalDns {
    pub path: String,
    /// The service, when `path` is the shared service host.
    #[serde(default)]
    pub service: Option<String>,
}

impl LocalDns {
    /// The command that allows it.
    pub fn allow_command(&self) -> String {
        match &self.service {
            Some(s) => format!("phoswire allow \"{}\" --service {s}", self.path),
            None => format!("phoswire allow \"{}\"", self.path),
        }
    }
}

/// Most addresses remembered per blocked program.
pub const MAX_REMOTES: usize = 16;

impl Blocked {
    /// Records another attempt at `remote`.
    pub fn seen(&mut self, remote: String, protocol: u8, now: u64) {
        self.count += 1;
        self.last = now;
        self.protocol = protocol;
        self.remotes.retain(|r| *r != remote);
        self.remotes.insert(0, remote.clone());
        self.remotes.truncate(MAX_REMOTES);
        self.remote = remote;
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "reply", rename_all = "snake_case")]
pub enum Reply {
    Done { message: String },
    Status(Status),
    Rules {
        rules: Vec<Rule>,
        /// Whether paranoid mode is on, which suspends some of `rules` (see
        /// [`crate::config::suspended`]). Older services leave it out.
        #[serde(default)]
        paranoid: bool,
    },
    Blocked {
        entries: Vec<Blocked>,
        /// Paranoid mode is blocking services acting as a signed-in user
        /// (see [`crate::config::Config::user_services_held`]).
        #[serde(default)]
        user_services_held: bool,
        /// See [`LocalDns`].
        #[serde(default)]
        dns_blocked: Option<LocalDns>,
    },
    Connections {
        mode: Mode,
        #[serde(default)]
        paranoid: bool,
        apps: Vec<AppConnections>,
    },
    Blocklists {
        lists: Vec<BlocklistInfo>,
        filters: usize,
        /// Why the last download of a list failed, by list name; the copy
        /// in force stays. Older services leave it out.
        #[serde(default)]
        errors: BTreeMap<String, String>,
    },
    BlocklistHits { hits: Vec<BlocklistHit> },
    Error { message: String },
}

/// Sends one request to the running service.
pub fn request(req: &Request) -> Result<Reply, String> {
    request_on(PIPE_NAME, false, req)
}

/// Sends a read-only request over the viewer pipe, which needs no
/// administrator rights.
pub fn view_request(req: &Request) -> Result<Reply, String> {
    request_on(VIEW_PIPE_NAME, true, req)
}

fn request_on(name: &str, viewer: bool, req: &Request) -> Result<Reply, String> {
    let mut last = None;
    // The server handles one client at a time; retry briefly if it is busy.
    for _ in 0..20 {
        // Identification level: whoever serves the pipe may see who we are but
        // can never act with our (elevated) token.
        let opened = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(name);
        match opened {
            Ok(mut pipe) => {
                // An unprivileged program can create a pipe with this name
                // while the service is down; never talk to one.
                match handle_owner_trusted(pipe.as_raw_handle() as HANDLE) {
                    Ok(true) => {}
                    Ok(false) => {
                        // Name the culprit: the service cannot evict it, but
                        // an administrator can.
                        let mut pid = 0u32;
                        let found = unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle() as HANDLE, &mut pid) };
                        let holder = match (found != 0 && pid != 0, process_path(pid)) {
                            (true, Some(path)) => format!("process {pid} ({path})"),
                            (true, None) => format!("process {pid}"),
                            (false, _) => "another program".into(),
                        };
                        return Err(format!(
                            "{name} is not served by the Phoswire service: {holder}, running without \
                             administrator rights, has taken the name. Refusing to use it. The firewall itself \
                             keeps filtering; end that program and the service takes the name back within seconds."
                        ));
                    }
                    Err(code) => return Err(format!("cannot verify who serves {name} (error {code})")),
                }
                let mut line = serde_json::to_string(req).map_err(|e| e.to_string())?;
                line.push('\n');
                pipe.write_all(line.as_bytes()).map_err(|e| format!("sending request: {e}"))?;
                let mut reply = String::new();
                BufReader::new(pipe)
                    .read_line(&mut reply)
                    .map_err(|e| format!("reading reply: {e}"))?;
                return serde_json::from_str(&reply).map_err(|e| format!("bad reply from service: {e}"));
            }
            Err(e) => {
                let busy = e.raw_os_error() == Some(231); // ERROR_PIPE_BUSY
                last = Some(e);
                if !busy {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
    }
    let e = last.unwrap();
    Err(match e.kind() {
        std::io::ErrorKind::NotFound if viewer => {
            "the Phoswire service is not running, or is too old to have the viewer pipe".into()
        }
        std::io::ErrorKind::PermissionDenied if viewer => {
            "access denied: the viewer pipe is only open to users signed in at this computer".into()
        }
        std::io::ErrorKind::NotFound => {
            "the Phoswire service is not running (run `phoswire install` or `phoswire start` from an elevated prompt)".into()
        }
        std::io::ErrorKind::PermissionDenied => {
            "access denied: controlling the firewall requires an elevated (Administrator) prompt".into()
        }
        _ => format!("cannot reach the Phoswire service: {e}"),
    })
}

/// Serves the control pipe forever on the calling thread.
pub fn serve(handler: impl FnMut(Request) -> Reply) -> Result<(), String> {
    serve_on(PIPE_NAME, PIPE_SDDL, handler)
}

/// Serves the viewer pipe forever on the calling thread. Requests that would
/// change anything are refused here, whatever `handler` would do with them.
pub fn serve_view(mut handler: impl FnMut(Request) -> Reply) -> Result<(), String> {
    serve_on(VIEW_PIPE_NAME, VIEW_PIPE_SDDL, |req| {
        if req.read_only() {
            handler(req)
        } else {
            Reply::Error { message: "the viewer pipe is read-only; use `phoswire` from an elevated prompt".into() }
        }
    })
}

fn serve_on(name: &str, sddl: &str, mut handler: impl FnMut(Request) -> Reply) -> Result<(), String> {
    let mut sd = sddl_to_sd(sddl)?;
    let mut sa: SECURITY_ATTRIBUTES = unsafe { zeroed() };
    sa.nLength = std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32;
    sa.lpSecurityDescriptor = sd.as_mut_ptr().cast();

    let pipe: HANDLE = unsafe {
        CreateNamedPipeW(
            wide(name).as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            MAX_REQUEST as u32,
            MAX_REQUEST as u32,
            0,
            &sa,
        )
    };
    if pipe == INVALID_HANDLE_VALUE {
        return Err(format!("cannot create {name} (error {})", last_error()));
    }
    // Manual reset, as overlapped I/O wants.
    let event = unsafe { CreateEventW(null(), 1, 0, null()) };
    if event.is_null() {
        let e = last_error();
        unsafe { CloseHandle(pipe) };
        return Err(format!("cannot serve {name} (error {e})"));
    }
    let server = Server { pipe, event };

    loop {
        if server.connect() {
            // A request that does not arrive in time, or whole, gets no
            // answer: the client is cut off, so the next one can be served.
            if let Some(line) = server.read_line(Instant::now() + REQUEST_TIMEOUT) {
                let reply = match serde_json::from_slice::<Request>(&line) {
                    Ok(req) => handler(req),
                    Err(e) => Reply::Error { message: format!("bad request: {e}") },
                };
                let mut out = serde_json::to_vec(&reply).unwrap_or_default();
                out.push(b'\n');
                let deadline = Instant::now() + REPLY_TIMEOUT;
                if server.write_all(&out, deadline) {
                    // Disconnecting throws away what the client has not read
                    // yet; let it read the reply and hang up first.
                    server.wait_for_hangup(deadline);
                }
            }
        } else {
            // Typically a client that left before it was served; avoid a hot
            // loop should it be anything worse.
            std::thread::sleep(Duration::from_millis(50));
        }
        unsafe { DisconnectNamedPipe(pipe) };
    }
}

/// The server end of a pipe, used with overlapped I/O so that every read
/// and write can be given up, and cancelled, once its deadline passes.
struct Server {
    pipe: HANDLE,
    event: HANDLE,
}

impl Drop for Server {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.event);
            CloseHandle(self.pipe);
        }
    }
}

impl Server {
    fn overlapped(&self) -> OVERLAPPED {
        let mut ov: OVERLAPPED = unsafe { zeroed() };
        ov.hEvent = self.event;
        unsafe { ResetEvent(self.event) };
        ov
    }

    /// Completes the operation that the call returning `started` began on
    /// `ov`: its byte count, or `None` if it failed or `deadline` came
    /// first, in which case it is cancelled.
    ///
    /// # Safety
    /// `ov`, and the buffer the operation was given, must be the ones it was
    /// started with; this returns only once the system is done with both.
    unsafe fn finish(&self, ov: &mut OVERLAPPED, started: i32, deadline: Option<Instant>) -> Option<u32> {
        if started == 0 && last_error() != ERROR_IO_PENDING {
            return None;
        }
        let wait = match deadline {
            None => INFINITE,
            Some(d) => d.saturating_duration_since(Instant::now()).as_millis().min(u128::from(INFINITE - 1)) as u32,
        };
        let mut n = 0u32;
        if WaitForSingleObject(self.event, wait) != WAIT_OBJECT_0 {
            CancelIoEx(self.pipe, ov);
            // Wait for the cancellation to land before `ov` and the buffer go.
            GetOverlappedResult(self.pipe, ov, &mut n, 1);
            return None;
        }
        (GetOverlappedResult(self.pipe, ov, &mut n, 0) != 0).then_some(n)
    }

    /// Waits, for as long as it takes, for a client to connect.
    fn connect(&self) -> bool {
        unsafe {
            let mut ov = self.overlapped();
            let started = ConnectNamedPipe(self.pipe, &mut ov);
            // Connected between creating (or disconnecting) the pipe and now.
            if started == 0 && last_error() == ERROR_PIPE_CONNECTED {
                return true;
            }
            self.finish(&mut ov, started, None).is_some()
        }
    }

    fn read(&self, buf: &mut [u8], deadline: Instant) -> Option<usize> {
        unsafe {
            let mut ov = self.overlapped();
            let started = ReadFile(self.pipe, buf.as_mut_ptr(), buf.len() as u32, null_mut(), &mut ov);
            self.finish(&mut ov, started, Some(deadline)).map(|n| n as usize)
        }
    }

    /// One request line, without its newline, if all of it arrives in time.
    fn read_line(&self, deadline: Instant) -> Option<Vec<u8>> {
        let mut line = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let read = self.read(&mut buf, deadline).filter(|&n| n > 0)?;
            line.extend_from_slice(&buf[..read]);
            if let Some(end) = line.iter().position(|&b| b == b'\n') {
                line.truncate(end);
                return Some(line);
            }
            if line.len() > MAX_REQUEST {
                return None;
            }
        }
    }

    fn write_all(&self, mut data: &[u8], deadline: Instant) -> bool {
        while !data.is_empty() {
            let written = unsafe {
                let mut ov = self.overlapped();
                let started = WriteFile(self.pipe, data.as_ptr(), data.len() as u32, null_mut(), &mut ov);
                self.finish(&mut ov, started, Some(deadline))
            };
            match written {
                Some(n) if n > 0 => data = &data[n as usize..],
                _ => return false,
            }
        }
        true
    }

    /// Waits until the client closes its end (a read then fails), or
    /// `deadline`. Anything more it sends is ignored.
    fn wait_for_hangup(&self, deadline: Instant) {
        let mut buf = [0u8; 512];
        while self.read(&mut buf, deadline).is_some_and(|n| n > 0) {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocked_entries_remember_each_address_once_latest_first() {
        // As an older service sends it.
        let old = r#"{"path":"a.exe","inbound":false,"protocol":6,"remote":"1.1.1.1:443","count":1,"last":1}"#;
        let mut b: Blocked = serde_json::from_str(old).unwrap();
        assert!(!b.as_user && b.remotes.is_empty());
        b.remotes = vec![b.remote.clone()];
        b.seen("2.2.2.2:80".into(), 6, 2);
        b.seen("1.1.1.1:443".into(), 6, 3);
        assert_eq!((b.count, b.last, b.remote.as_str()), (3, 3, "1.1.1.1:443"));
        assert_eq!(b.remotes, ["1.1.1.1:443", "2.2.2.2:80"]);
        for i in 0..40 {
            b.seen(format!("3.3.3.3:{i}"), 6, 4);
        }
        assert_eq!(b.remotes.len(), MAX_REMOTES);
        assert_eq!(b.remotes[0], b.remote);
    }

    /// The client-side impostor check must be able to read the owner of a
    /// pipe it opened at identification level. A pipe made by an ordinary
    /// (non-elevated) process is exactly what an impostor's looks like.
    #[test]
    fn pipe_owner_can_be_read_by_the_client() {
        let name = format!("{PIPE_NAME}-test-{}", std::process::id());
        let server = unsafe {
            CreateNamedPipeW(
                wide(&name).as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                4096,
                4096,
                0,
                std::ptr::null(),
            )
        };
        assert_ne!(server, INVALID_HANDLE_VALUE, "error {}", last_error());
        let client = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(&name)
            .unwrap();
        let verdict = handle_owner_trusted(client.as_raw_handle() as HANDLE);
        println!("owner trusted: {verdict:?}");
        assert!(verdict.is_ok(), "{verdict:?}");
    }

    /// The tray runs without administrator rights, so an ordinary user must
    /// get through the viewer pipe's permissions.
    #[test]
    fn viewer_pipe_admits_signed_in_users() {
        let name = format!("{VIEW_PIPE_NAME}-test-{}", std::process::id());
        // Setting an Administrators owner needs elevation, so the test pipe
        // keeps its default owner. An unelevated client then refuses it as an
        // impostor, but only after the open has passed the access check.
        let sddl = VIEW_PIPE_SDDL.trim_start_matches("O:BAG:SY");
        let server = name.clone();
        std::thread::spawn(move || serve_on(&server, sddl, |_| Reply::Done { message: "seen".into() }));
        std::thread::sleep(std::time::Duration::from_millis(300));
        match request_on(&name, true, &Request::List) {
            Ok(Reply::Done { message }) => assert_eq!(message, "seen"), // elevated: owner is Administrators
            Ok(other) => panic!("unexpected reply {other:?}"),
            Err(e) => assert!(e.contains("is not served by the Phoswire service"), "{e}"),
        }
    }

    /// A client that connects and then says nothing is cut off after
    /// `REQUEST_TIMEOUT`, and the next client is served.
    #[test]
    fn a_silent_client_does_not_keep_the_pipe() {
        use std::io::Read;
        let name = format!("{VIEW_PIPE_NAME}-silent-{}", std::process::id());
        let sddl = VIEW_PIPE_SDDL.trim_start_matches("O:BAG:SY");
        let server = name.clone();
        std::thread::spawn(move || serve_on(&server, sddl, |_| Reply::Done { message: "seen".into() }));
        std::thread::sleep(Duration::from_millis(300));
        let open = || std::fs::OpenOptions::new().read(true).write(true).open(&name);

        let mut silent = open().expect("first client");
        std::thread::sleep(REQUEST_TIMEOUT + Duration::from_secs(1));
        let mut rest = Vec::new();
        // Disconnected without an answer: reading ends at once, empty.
        let _ = silent.read_to_end(&mut rest);
        assert!(rest.is_empty(), "{:?}", String::from_utf8_lossy(&rest));

        let mut next = open().expect("the pipe must be free again");
        next.write_all(b"{\"cmd\":\"list\"}\n").unwrap();
        let mut reply = String::new();
        BufReader::new(next).read_line(&mut reply).unwrap();
        assert!(reply.contains("seen"), "{reply}");
    }

    /// A client that sends a request but never reads the answer is let go
    /// once `REPLY_TIMEOUT` passes, even when the answer does not fit the
    /// pipe's buffer.
    #[test]
    fn a_client_that_never_reads_does_not_keep_the_pipe() {
        let name = format!("{VIEW_PIPE_NAME}-unread-{}", std::process::id());
        let sddl = VIEW_PIPE_SDDL.trim_start_matches("O:BAG:SY");
        let server = name.clone();
        let big = "x".repeat(4 * MAX_REQUEST);
        std::thread::spawn(move || serve_on(&server, sddl, move |_| Reply::Done { message: big.clone() }));
        std::thread::sleep(Duration::from_millis(300));
        let open = || std::fs::OpenOptions::new().read(true).write(true).open(&name);

        let mut idle = open().expect("first client");
        idle.write_all(b"{\"cmd\":\"list\"}\n").unwrap();
        let started = Instant::now();
        let next = loop {
            match open() {
                Ok(pipe) => break pipe,
                Err(e) if e.raw_os_error() == Some(231) && started.elapsed() < REPLY_TIMEOUT * 2 => {
                    std::thread::sleep(Duration::from_millis(100))
                }
                Err(e) => panic!("pipe still taken after {:?}: {e}", started.elapsed()),
            }
        };
        drop(idle);
        let mut next = next;
        next.write_all(b"{\"cmd\":\"list\"}\n").unwrap();
        let mut reply = String::new();
        BufReader::new(next).read_line(&mut reply).unwrap();
        assert!(reply.len() > 4 * MAX_REQUEST, "{}", reply.len());
    }

    #[test]
    fn only_requests_that_change_nothing_are_read_only() {
        assert!(Request::Status.read_only());
        assert!(Request::List.read_only());
        assert!(Request::Blocked.read_only());
        assert!(Request::Connections.read_only());
        assert!(!Request::ClearBlocked.read_only());
        assert!(!Request::RemoveIndex { index: 1 }.read_only());
        assert!(!Request::Remove { path: "x".into(), service: None }.read_only());
        assert!(!Request::SetMode { mode: Mode::Learning, hours: None }.read_only());
        // Changes nothing, but names import paths and download URLs.
        assert!(!Request::Blocklists.read_only());
        assert!(Request::BlocklistHits.read_only());
        assert!(!Request::ClearBlocklistHits.read_only());
        assert!(!Request::BlocklistAdd { name: "x".into(), path: Some("y".into()), url: None }.read_only());
        assert!(!Request::BlocklistUpdate { name: None, force: false }.read_only());
        assert!(!Request::BlocklistRemove { name: "x".into() }.read_only());
        // Parsed rather than built, so fields added to `Allow` later need no change here.
        let allow: Request = serde_json::from_str(r#"{"cmd":"allow","path":"x","service":null,"inbound":false}"#).unwrap();
        assert!(!allow.read_only());
    }
}
