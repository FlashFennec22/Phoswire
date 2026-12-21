//! Small Win32 helpers: strings, device paths, service SIDs, and mapping a
//! local port back to the process and services that own it.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::{null, null_mut};
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use windows_sys::core::GUID;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows_sys::Win32::UI::Shell::{
    SHGetKnownFolderPath, FOLDERID_ProgramData, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX64,
    FOLDERID_ProgramFilesX86,
};

use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, NO_ERROR,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
    MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
    GetSecurityInfo, SetNamedSecurityInfoW, SE_FILE_OBJECT, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    AclSizeInformation, GetAce, GetAclInformation, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
    IsWellKnownSid, LookupAccountNameW, WinBuiltinAdministratorsSid, WinLocalSystemSid, ACCESS_ALLOWED_ACE,
    ACL, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSID,
};
use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW,
    SC_ENUM_PROCESS_INFO, SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE,
    SERVICE_WIN32,
};

pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_ICMPV6: u8 = 58;
const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
const SDDL_REVISION_1: u32 = 1;
const SERVICE_USERSERVICE_INSTANCE: u32 = 0x80;

/// NUL-terminated UTF-16.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Reads a NUL-terminated UTF-16 string.
///
/// # Safety
/// `p` must be null or point to a NUL-terminated UTF-16 string.
pub unsafe fn from_wide_ptr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0;
    while *p.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
}

pub fn last_error() -> u32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32
}

// ---------------------------------------------------------------------------
// System folders
// ---------------------------------------------------------------------------
//
// These are asked of Windows, never read from environment variables. The
// elevated CLI inherits its environment from the unelevated user, who could
// otherwise point `ProgramFiles` at a folder of their own and have the
// service installed there, to run whatever they then put in it as SYSTEM.

fn known_folder(id: &GUID) -> Option<String> {
    let mut path = null_mut();
    let hr = unsafe { SHGetKnownFolderPath(id, 0, null_mut(), &mut path) };
    let found = (hr >= 0 && !path.is_null()).then(|| unsafe { from_wide_ptr(path) });
    unsafe { CoTaskMemFree(path.cast()) };
    found.filter(|p| !p.is_empty())
}

/// `C:\Program Files`
pub fn program_files() -> &'static str {
    static DIR: OnceLock<String> = OnceLock::new();
    DIR.get_or_init(|| known_folder(&FOLDERID_ProgramFiles).unwrap_or_else(|| r"C:\Program Files".into()))
}

/// `C:\ProgramData`
pub fn program_data() -> &'static str {
    static DIR: OnceLock<String> = OnceLock::new();
    DIR.get_or_init(|| known_folder(&FOLDERID_ProgramData).unwrap_or_else(|| r"C:\ProgramData".into()))
}

/// `C:\Windows`
pub fn windows_dir() -> &'static str {
    static DIR: OnceLock<String> = OnceLock::new();
    DIR.get_or_init(|| {
        let mut buf = [0u16; 260];
        let n = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if n == 0 || n >= buf.len() {
            r"C:\Windows".into()
        } else {
            String::from_utf16_lossy(&buf[..n])
        }
    })
}

/// `C:\Windows\System32\svchost.exe`, the shared Windows service host.
pub fn system_svchost() -> String {
    format!("{}\\System32\\svchost.exe", windows_dir())
}

/// True only for the real service host, not any file that shares its name.
pub fn is_svchost(path: &str) -> bool {
    path.eq_ignore_ascii_case(&system_svchost())
}

/// The system folder `path` is in or is, if any: Program Files or Windows,
/// where ordinary users cannot create anything by default, or ProgramData,
/// where they can create folders of their own. Returns the folder's length
/// and whether it is ProgramData.
fn protected_root(path: &str) -> Option<(usize, bool)> {
    static DIRS: OnceLock<Vec<(String, bool)>> = OnceLock::new();
    let dirs = DIRS.get_or_init(|| {
        let mut dirs = vec![program_files().to_string(), windows_dir().to_string()];
        dirs.extend(known_folder(&FOLDERID_ProgramFilesX86));
        dirs.extend(known_folder(&FOLDERID_ProgramFilesX64));
        let mut dirs: Vec<_> = dirs.iter().map(|d| (d.to_ascii_lowercase(), false)).collect();
        dirs.push((program_data().to_ascii_lowercase(), true));
        dirs
    });
    let lower = path.to_ascii_lowercase();
    dirs.iter().find_map(|(dir, data)| {
        let rest = lower.strip_prefix(dir.as_str())?;
        (rest.is_empty() || rest.starts_with('\\')).then_some((dir.len(), *data))
    })
}

/// True when no program without administrator rights can add, replace or
/// rename anything in folder `dir`, nor in the folders between it and the
/// Program Files, Windows or ProgramData folder it is in.
///
/// A folder that is missing or cannot be examined is judged by where it is:
/// under ProgramData anyone may create it, elsewhere only administrators.
pub fn dir_tree_protected(dir: &str) -> bool {
    let Some((root_len, data)) = protected_root(dir) else { return false };
    let mut d = Path::new(dir.trim_end_matches('\\'));
    if data && d.as_os_str().len() <= root_len {
        return false; // ProgramData itself: anyone may add folders
    }
    while d.as_os_str().len() > root_len {
        match open_to_unprivileged(d) {
            Some(true) => return false,
            None if data => return false,
            _ => {}
        }
        let Some(parent) = d.parent() else { break };
        d = parent;
    }
    true
}

/// True when only administrators can create the folders a version pattern
/// would trust, i.e. when the pattern cannot be used to slip in a program.
pub fn pattern_protected(pattern: &str) -> bool {
    crate::config::split_pattern(pattern).is_some_and(|(dir, _, _)| dir_tree_protected(dir))
}

/// True when a program without administrator rights cannot put a different
/// file at `path`, so the file a rule trusts cannot simply be swapped.
///
/// Being under Program Files or Windows is not enough: both contain folders
/// any user can write to (`C:\Windows\Temp`, badly installed applications),
/// so the permissions of the file and of the folders above it are checked as
/// well. For a version pattern, what matters is who may create versions.
pub fn path_protected(path: &str) -> bool {
    if path.eq_ignore_ascii_case(crate::config::SYSTEM_APP) {
        return true;
    }
    if crate::config::is_pattern(path) {
        return pattern_protected(path);
    }
    let file = Path::new(path);
    // A file that is missing or cannot be examined is judged by its folder.
    !open_to_unprivileged(file).unwrap_or(false)
        && file.parent().is_some_and(|dir| dir_tree_protected(&dir.to_string_lossy()))
}

// ---------------------------------------------------------------------------
// Device paths
// ---------------------------------------------------------------------------

/// `\device\harddiskvolume3` (lower case) -> `C:`
fn device_map() -> Vec<(String, String)> {
    let mut map = Vec::new();
    let mut buf = [0u16; 512];
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let n = unsafe { QueryDosDeviceW(wide(&drive).as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if n > 0 {
            let target = unsafe { from_wide_ptr(buf.as_ptr()) };
            map.push((target.to_ascii_lowercase(), drive));
        }
    }
    // Longest device name first so `harddiskvolume1` never shadows `harddiskvolume10`.
    map.sort_by_key(|(dev, _)| std::cmp::Reverse(dev.len()));
    map
}

/// Converts `C:\dir\app.exe` into the lower-case NT device path WFP uses as
/// an application id (`\device\harddiskvolume3\dir\app.exe`), without opening
/// the file.
pub fn dos_to_nt(path: &str) -> Option<String> {
    let (drive, rest) = (path.get(..2)?, path.get(2..)?);
    if !drive.ends_with(':') || !rest.starts_with('\\') {
        return None;
    }
    let mut buf = [0u16; 512];
    let n = unsafe { QueryDosDeviceW(wide(drive).as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 {
        return None;
    }
    let device = unsafe { from_wide_ptr(buf.as_ptr()) };
    Some(format!("{device}{rest}").to_lowercase())
}

/// Converts the NT device path WFP reports (`\device\harddiskvolume3\...`)
/// into a drive-letter path. Anything else (e.g. `System`) is returned as is.
pub fn nt_to_dos(nt: &str) -> String {
    // Drive letters get reassigned (removable media), so the map expires.
    const MAX_AGE: Duration = Duration::from_secs(30);
    const MISS_REFRESH: Duration = Duration::from_secs(5);
    type DriveMap = (Option<Instant>, Vec<(String, String)>);
    static MAP: Mutex<DriveMap> = Mutex::new((None, Vec::new()));
    if !nt.starts_with('\\') {
        return nt.to_string();
    }
    let lower = nt.to_ascii_lowercase();
    let lookup = |map: &[(String, String)]| {
        map.iter().find_map(|(dev, drive)| {
            let rest = lower.strip_prefix(dev.as_str())?;
            rest.starts_with('\\').then(|| format!("{}{}", drive, &nt[dev.len()..]))
        })
    };
    let mut guard = MAP.lock().unwrap();
    let age = guard.0.map(|at| at.elapsed());
    if age.is_none_or(|a| a > MAX_AGE) {
        *guard = (Some(Instant::now()), device_map());
    }
    if let Some(p) = lookup(&guard.1) {
        return p;
    }
    // Unknown volume: it may have been mounted since the map was built. Paths
    // with no drive letter at all (network shares) must not rebuild it every time.
    if age.is_some_and(|a| a > MISS_REFRESH && a <= MAX_AGE) {
        *guard = (Some(Instant::now()), device_map());
        if let Some(p) = lookup(&guard.1) {
            return p;
        }
    }
    nt.to_string()
}

/// The NT device path of something that has no drive letter: an NT path is
/// passed through, and `\\server\share\app.exe` becomes
/// `\device\mup\server\share\app.exe`. Never touches the file, so the
/// service does not authenticate to a remote server just to build a rule.
pub fn device_path(path: &str) -> Option<String> {
    let lower = path.to_lowercase();
    if lower.starts_with("\\device\\") {
        return Some(lower);
    }
    let unc = lower.strip_prefix("\\\\")?;
    (!unc.starts_with(['?', '.'])).then(|| format!("\\device\\mup\\{unc}"))
}

// ---------------------------------------------------------------------------
// Security descriptors
// ---------------------------------------------------------------------------

/// Converts SDDL into a self-relative security descriptor.
pub fn sddl_to_sd(sddl: &str) -> Result<Vec<u8>, String> {
    let mut sd = null_mut();
    let mut len = 0u32;
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(sddl).as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            &mut len,
        )
    };
    if ok == 0 {
        return Err(format!("bad security descriptor `{sddl}` (error {})", last_error()));
    }
    let bytes = unsafe { std::slice::from_raw_parts(sd as *const u8, len as usize).to_vec() };
    unsafe { LocalFree(sd) };
    Ok(bytes)
}

fn sid_trusted(sid: PSID) -> bool {
    !sid.is_null()
        && unsafe {
            IsWellKnownSid(sid, WinLocalSystemSid) != 0 || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
        }
}

/// SYSTEM, Administrators or TrustedInstaller (which owns Windows itself).
fn sid_privileged(sid: PSID) -> bool {
    const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    if sid_trusted(sid) {
        return true;
    }
    let mut text = null_mut();
    if sid.is_null() || unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return false;
    }
    let s = unsafe { from_wide_ptr(text) };
    unsafe { LocalFree(text.cast()) };
    s == TRUSTED_INSTALLER
}

/// True when the permissions let an account other than the privileged ones
/// change, replace or delete the object (for a folder: add or remove files).
///
/// # Safety
/// `dacl` must be null or point to a valid ACL.
pub unsafe fn dacl_open_to_unprivileged(dacl: *const ACL) -> bool {
    // FILE_WRITE_DATA / ADD_FILE, FILE_APPEND_DATA / ADD_SUBDIRECTORY,
    // FILE_DELETE_CHILD, DELETE, WRITE_DAC, WRITE_OWNER, GENERIC_ALL, GENERIC_WRITE.
    const WRITE: u32 = 0x2 | 0x4 | 0x40 | 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x1000_0000 | 0x4000_0000;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const INHERIT_ONLY_ACE: u8 = 0x08;
    if dacl.is_null() {
        return true; // no permissions at all: everyone has full access
    }
    let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
    let size = std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32;
    if GetAclInformation(dacl, (&mut info as *mut ACL_SIZE_INFORMATION).cast(), size, AclSizeInformation) == 0 {
        return false;
    }
    (0..info.AceCount).any(|i| {
        let mut ace = null_mut();
        if GetAce(dacl, i, &mut ace) == 0 {
            return false;
        }
        let ace = ace as *const ACCESS_ALLOWED_ACE;
        let header = (*ace).Header;
        // Inherit-only entries describe what children get, not this object.
        header.AceType == ACCESS_ALLOWED_ACE_TYPE
            && header.AceFlags & INHERIT_ONLY_ACE == 0
            && (*ace).Mask & WRITE != 0
            && !sid_privileged(std::ptr::addr_of!((*ace).SidStart) as PSID)
    })
}

/// Whether an unprivileged account owns or may modify the file or folder;
/// `None` if it does not exist or its permissions cannot be read.
fn open_to_unprivileged(path: &Path) -> Option<bool> {
    let mut owner: PSID = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut sd = null_mut();
    let rc = unsafe {
        GetNamedSecurityInfoW(
            wide(&path.to_string_lossy()).as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd,
        )
    };
    if rc != NO_ERROR {
        return None;
    }
    // An owner can always rewrite the permissions, whatever they say now.
    let open = !sid_privileged(owner) || unsafe { dacl_open_to_unprivileged(dacl) };
    unsafe { LocalFree(sd) };
    Some(open)
}

/// True when the file or directory is owned by SYSTEM or Administrators,
/// i.e. it was not planted by an unprivileged user.
pub fn path_owner_trusted(path: &Path) -> bool {
    let mut owner: PSID = null_mut();
    let mut sd = null_mut();
    let rc = unsafe {
        GetNamedSecurityInfoW(
            wide(&path.to_string_lossy()).as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        )
    };
    if rc != NO_ERROR {
        return false;
    }
    let trusted = sid_trusted(owner);
    unsafe { LocalFree(sd) };
    trusted
}

/// Same check for an open kernel object such as a named pipe. `Err` carries
/// the Win32 error when the owner could not be read at all.
pub(crate) fn handle_owner_trusted(handle: HANDLE) -> Result<bool, u32> {
    let mut owner: PSID = null_mut();
    let mut sd = null_mut();
    let rc = unsafe {
        GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        )
    };
    if rc != NO_ERROR {
        return Err(rc);
    }
    let trusted = sid_trusted(owner);
    unsafe { LocalFree(sd) };
    Ok(trusted)
}

/// Gives a directory to Administrators and replaces its permissions with
/// "SYSTEM and Administrators only", cutting off what it inherited from its
/// parent. Windows re-derives the permissions of everything inside it.
pub fn lock_down(dir: &Path) -> Result<(), String> {
    let mut sd = sddl_to_sd("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")?;
    let name = wide(&dir.to_string_lossy());
    unsafe {
        let (mut owner, mut owner_defaulted): (PSID, i32) = (null_mut(), 0);
        let (mut dacl, mut present, mut dacl_defaulted): (*mut ACL, i32, i32) = (null_mut(), 0, 0);
        if GetSecurityDescriptorOwner(sd.as_mut_ptr().cast(), &mut owner, &mut owner_defaulted) == 0
            || GetSecurityDescriptorDacl(sd.as_mut_ptr().cast(), &mut present, &mut dacl, &mut dacl_defaulted) == 0
            || present == 0
        {
            return Err(format!("cannot build permissions for {}", dir.display()));
        }
        let rc = SetNamedSecurityInfoW(
            name.as_ptr() as _,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            owner,
            null_mut(),
            dacl,
            null_mut(),
        );
        if rc != NO_ERROR {
            return Err(format!("cannot restrict {} to administrators (error {rc})", dir.display()));
        }
    }
    Ok(())
}

/// The `S-1-5-80-…` SID of a Windows service.
fn service_sid_string(service: &str) -> Result<String, String> {
    let account = wide(&format!("NT SERVICE\\{service}"));
    let mut sid = [0u8; 256];
    let mut sid_len = sid.len() as u32;
    let mut domain = [0u16; 256];
    let mut domain_len = domain.len() as u32;
    let mut kind = 0;
    let ok = unsafe {
        LookupAccountNameW(
            null(),
            account.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut sid_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        )
    };
    if ok == 0 {
        return Err(format!("unknown service `{service}` (error {})", last_error()));
    }
    let mut text = null_mut();
    if unsafe { ConvertSidToStringSidW(sid.as_mut_ptr().cast(), &mut text) } == 0 {
        return Err(format!("cannot format SID of service `{service}`"));
    }
    let s = unsafe { from_wide_ptr(text) };
    unsafe { LocalFree(text.cast()) };
    Ok(s)
}

/// A security descriptor that only a token carrying the service's SID passes;
/// used as a WFP `ALE_USER_ID` condition to scope a rule to one service.
pub fn service_sd(service: &str) -> Result<Vec<u8>, String> {
    let sid = service_sid_string(service)?;
    sddl_to_sd(&format!("O:SYG:SYD:(A;;CCRC;;;{sid})"))
}

/// A security descriptor that the token of anyone signed in at the computer
/// (or over Remote Desktop) passes, and the services' own accounts do not.
pub fn signed_in_user_sd() -> Result<Vec<u8>, String> {
    sddl_to_sd("O:SYG:SYD:(A;;CCRC;;;IU)")
}

/// True for the SID of a person's account: local or domain (`S-1-5-21-…`)
/// or Microsoft Entra (`S-1-12-1-…`), as opposed to SYSTEM and the like.
pub fn is_user_sid(sid: &str) -> bool {
    sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-")
}

/// The text form of a SID, or `None` if it is not valid.
///
/// # Safety
/// `sid` must be null or point to a SID.
pub unsafe fn sid_to_string(sid: PSID) -> Option<String> {
    let mut text = null_mut();
    if sid.is_null() || ConvertSidToStringSidW(sid, &mut text) == 0 {
        return None;
    }
    let s = from_wide_ptr(text);
    LocalFree(text.cast());
    Some(s)
}

/// Like [`service_sd`], for the account this process runs as: SYSTEM for
/// the service, the administrator for `phoswire run`.
pub fn own_user_sd() -> Result<Vec<u8>, String> {
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let sid = unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(format!("cannot open this process's token (error {})", last_error()));
        }
        // u64-backed so TOKEN_USER is suitably aligned.
        let mut buf = vec![0u64; 64];
        let mut len = 0u32;
        let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut len);
        CloseHandle(token);
        if ok == 0 {
            return Err(format!("cannot read this process's account (error {})", last_error()));
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut text = null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut text) == 0 {
            return Err(format!("cannot convert this process's account (error {})", last_error()));
        }
        let s = from_wide_ptr(text);
        LocalFree(text.cast());
        s
    };
    sddl_to_sd(&format!("O:SYG:SYD:(A;;CCRC;;;{sid})"))
}

// ---------------------------------------------------------------------------
// Port -> process -> services
// ---------------------------------------------------------------------------

/// Calls a `GetExtended*Table`-style function, growing the buffer as needed.
/// The buffer is `u64`-backed so the table structs are suitably aligned.
fn fetch_table(call: impl Fn(*mut core::ffi::c_void, *mut u32) -> u32) -> Option<Vec<u64>> {
    let mut size = 0u32;
    call(null_mut(), &mut size);
    for _ in 0..4 {
        let mut buf = vec![0u64; (size as usize).div_ceil(8) + 64];
        size = (buf.len() * 8) as u32;
        match call(buf.as_mut_ptr().cast(), &mut size) {
            NO_ERROR => return Some(buf),
            ERROR_INSUFFICIENT_BUFFER => continue,
            _ => return None,
        }
    }
    None
}

fn net_port(p: u32) -> u16 {
    u16::from_be(p as u16)
}

/// Finds the process that currently owns `local_port`.
pub fn pid_for_port(protocol: u8, v6: bool, local_port: u16) -> Option<u32> {
    let af = if v6 { AF_INET6 } else { AF_INET };
    unsafe {
        match protocol {
            IPPROTO_TCP => {
                let buf = fetch_table(|p, s| GetExtendedTcpTable(p, s, 0, af, TCP_TABLE_OWNER_PID_ALL, 0))?;
                if v6 {
                    let t = buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
                    let rows: &[MIB_TCP6ROW_OWNER_PID] =
                        std::slice::from_raw_parts((*t).table.as_ptr(), (*t).dwNumEntries as usize);
                    rows.iter().find(|r| net_port(r.dwLocalPort) == local_port).map(|r| r.dwOwningPid)
                } else {
                    let t = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
                    let rows: &[MIB_TCPROW_OWNER_PID] =
                        std::slice::from_raw_parts((*t).table.as_ptr(), (*t).dwNumEntries as usize);
                    rows.iter().find(|r| net_port(r.dwLocalPort) == local_port).map(|r| r.dwOwningPid)
                }
            }
            IPPROTO_UDP => {
                let buf = fetch_table(|p, s| GetExtendedUdpTable(p, s, 0, af, UDP_TABLE_OWNER_PID, 0))?;
                if v6 {
                    let t = buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID;
                    let rows: &[MIB_UDP6ROW_OWNER_PID] =
                        std::slice::from_raw_parts((*t).table.as_ptr(), (*t).dwNumEntries as usize);
                    rows.iter().find(|r| net_port(r.dwLocalPort) == local_port).map(|r| r.dwOwningPid)
                } else {
                    let t = buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID;
                    let rows: &[MIB_UDPROW_OWNER_PID] =
                        std::slice::from_raw_parts((*t).table.as_ptr(), (*t).dwNumEntries as usize);
                    rows.iter().find(|r| net_port(r.dwLocalPort) == local_port).map(|r| r.dwOwningPid)
                }
            }
            _ => None,
        }
    }
}

/// Processes that currently hold a TCP connection to another machine.
///
/// This is the learner's second source: unlike WFP net events it reports the
/// owning process directly, at the cost of missing connections that open and
/// close between two polls.
///
/// UDP sockets are deliberately not counted. They have no connections, so
/// all the table can show is that a socket exists, and trusting that would
/// whitelist programs (and the kernel, for NetBIOS) that never sent anything.
/// UDP traffic is learned from net events, which report actual packets.
pub fn network_pids() -> HashSet<u32> {
    const LISTEN: u32 = 2; // MIB_TCP_STATE_LISTEN
    const V6_LOOPBACK: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let v4_external = |addr: u32| addr != 0 && addr & 0xff != 127;
    let mut pids = HashSet::new();
    unsafe {
        if let Some(buf) = fetch_table(|p, s| GetExtendedTcpTable(p, s, 0, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)) {
            let t = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
            let rows: &[MIB_TCPROW_OWNER_PID] =
                std::slice::from_raw_parts((*t).table.as_ptr(), (*t).dwNumEntries as usize);
            pids.extend(
                rows.iter()
                    .filter(|r| r.dwState != LISTEN && v4_external(r.dwRemoteAddr))
                    .map(|r| r.dwOwningPid),
            );
        }
        if let Some(buf) = fetch_table(|p, s| GetExtendedTcpTable(p, s, 0, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0)) {
            let t = buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
            let rows: &[MIB_TCP6ROW_OWNER_PID] =
                std::slice::from_raw_parts((*t).table.as_ptr(), (*t).dwNumEntries as usize);
            pids.extend(
                rows.iter()
                    .filter(|r| r.dwState != LISTEN && r.ucRemoteAddr != [0; 16] && r.ucRemoteAddr != V6_LOOPBACK)
                    .map(|r| r.dwOwningPid),
            );
        }
    }
    pids.remove(&0);
    pids
}

/// One row of the system's TCP table.
#[derive(Debug, Clone)]
pub struct TcpRow {
    pub pid: u32,
    pub local: IpAddr,
    pub local_port: u16,
    pub remote: IpAddr,
    pub remote_port: u16,
    /// `MIB_TCP_STATE`: 2 is listening, 5 established, 11 time-wait, ...
    pub state: u32,
}

/// Every TCP socket on the machine, IPv4 and IPv6, with its owning process.
pub fn tcp_table() -> Vec<TcpRow> {
    let mut out = Vec::new();
    unsafe {
        if let Some(buf) = fetch_table(|p, s| GetExtendedTcpTable(p, s, 0, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)) {
            let t = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
            let rows: &[MIB_TCPROW_OWNER_PID] =
                std::slice::from_raw_parts((*t).table.as_ptr(), (*t).dwNumEntries as usize);
            // Addresses are stored in network byte order.
            out.extend(rows.iter().map(|r| TcpRow {
                pid: r.dwOwningPid,
                local: Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes()).into(),
                local_port: net_port(r.dwLocalPort),
                remote: Ipv4Addr::from(r.dwRemoteAddr.to_ne_bytes()).into(),
                remote_port: net_port(r.dwRemotePort),
                state: r.dwState,
            }));
        }
        if let Some(buf) = fetch_table(|p, s| GetExtendedTcpTable(p, s, 0, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0)) {
            let t = buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
            let rows: &[MIB_TCP6ROW_OWNER_PID] =
                std::slice::from_raw_parts((*t).table.as_ptr(), (*t).dwNumEntries as usize);
            out.extend(rows.iter().map(|r| TcpRow {
                pid: r.dwOwningPid,
                local: Ipv6Addr::from(r.ucLocalAddr).into(),
                local_port: net_port(r.dwLocalPort),
                remote: Ipv6Addr::from(r.ucRemoteAddr).into(),
                remote_port: net_port(r.dwRemotePort),
                state: r.dwState,
            }));
        }
    }
    out
}

/// Full image path of a process; `System` for the kernel.
pub fn process_path(pid: u32) -> Option<String> {
    if pid == 4 {
        return Some(crate::config::SYSTEM_APP.to_string());
    }
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(process, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(process);
        (ok != 0).then(|| String::from_utf16_lossy(&buf[..len as usize]))
    }
}

/// Running Win32 services grouped by the process that hosts them.
pub fn services_by_pid() -> HashMap<u32, Vec<String>> {
    let mut out: HashMap<u32, Vec<String>> = HashMap::new();
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
        if scm.is_null() {
            return out;
        }
        let mut buf: Vec<u64> = vec![0; 32 * 1024];
        for _ in 0..4 {
            let (mut needed, mut count, mut resume) = (0u32, 0u32, 0u32);
            let ok = EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                buf.as_mut_ptr().cast(),
                (buf.len() * 8) as u32,
                &mut needed,
                &mut count,
                &mut resume,
                null(),
            );
            if ok == 0 {
                if last_error() == ERROR_MORE_DATA {
                    buf = vec![0; buf.len() + (needed as usize).div_ceil(8) + 1024];
                    continue;
                }
                break;
            }
            let entries = std::slice::from_raw_parts(
                buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
                count as usize,
            );
            for e in entries {
                let pid = e.ServiceStatusProcess.dwProcessId;
                // Per-user service instances ("CDPUserSvc_1a2b3") get a new
                // name, and so a new SID, at every logon; a rule for one
                // would be dead by the next session.
                let per_user = e.ServiceStatusProcess.dwServiceType & SERVICE_USERSERVICE_INSTANCE != 0;
                if pid != 0 && !per_user {
                    out.entry(pid).or_default().push(from_wide_ptr(e.lpServiceName));
                }
            }
            break;
        }
        CloseServiceHandle(scm);
    }
    out
}

/// The networks this machine's own addresses are on, as `(address, prefix
/// length)` with host bits left in: one per unicast address, IPv4 and IPv6,
/// loopback left out. These are what Windows reaches directly, without a
/// router, and they change whenever the machine joins another network.
pub fn onlink_prefixes() -> Vec<(IpAddr, u8)> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetUnicastIpAddressTable, MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
    };
    const AF_UNSPEC: u16 = 0;
    let mut out = Vec::new();
    unsafe {
        let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = null_mut();
        if GetUnicastIpAddressTable(AF_UNSPEC, &mut table) != NO_ERROR || table.is_null() {
            return out;
        }
        let rows: &[MIB_UNICASTIPADDRESS_ROW] =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        for row in rows {
            let addr = match u32::from(row.Address.si_family) {
                // `S_addr` is in network byte order.
                AF_INET => IpAddr::V4(Ipv4Addr::from(row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes())),
                AF_INET6 => IpAddr::V6(Ipv6Addr::from(row.Address.Ipv6.sin6_addr.u.Byte)),
                _ => continue,
            };
            if !addr.is_loopback() {
                out.push((addr, row.OnLinkPrefixLength));
            }
        }
        FreeMibTable(table.cast());
    }
    out
}

/// The DNS servers of every network adapter that is up.
pub fn dns_servers() -> Vec<IpAddr> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME, GAA_FLAG_SKIP_MULTICAST,
        GAA_FLAG_SKIP_UNICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{SOCKADDR_IN, SOCKADDR_IN6};
    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    const FLAGS: u32 =
        GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME;
    let mut out = Vec::new();
    let mut size = 16 * 1024u32;
    for _ in 0..4 {
        // u64-backed so the structs are suitably aligned.
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        size = (buf.len() * 8) as u32;
        let rc = unsafe { GetAdaptersAddresses(0, FLAGS, null(), buf.as_mut_ptr().cast(), &mut size) };
        if rc == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if rc != NO_ERROR {
            return out;
        }
        unsafe {
            let mut adapter = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
            while !adapter.is_null() {
                let mut server = (*adapter).FirstDnsServerAddress;
                while (*adapter).OperStatus == IfOperStatusUp && !server.is_null() {
                    let sockaddr = (*server).Address.lpSockaddr;
                    let addr = match u32::from((*sockaddr).sa_family) {
                        AF_INET => {
                            let a = &*(sockaddr as *const SOCKADDR_IN);
                            Some(IpAddr::V4(Ipv4Addr::from(a.sin_addr.S_un.S_addr.to_ne_bytes())))
                        }
                        AF_INET6 => {
                            let a = &*(sockaddr as *const SOCKADDR_IN6);
                            Some(IpAddr::V6(Ipv6Addr::from(a.sin6_addr.u.Byte)))
                        }
                        _ => None,
                    };
                    out.extend(addr.filter(|a| !out.contains(a)));
                    server = (*server).Next;
                }
                adapter = (*adapter).Next;
            }
        }
        return out;
    }
    out
}

/// Every UDP socket on `port`, as `(local address, process)`.
fn udp_owners(port: u16) -> Vec<(IpAddr, u32)> {
    let mut out = Vec::new();
    unsafe {
        if let Some(buf) = fetch_table(|p, s| GetExtendedUdpTable(p, s, 0, AF_INET, UDP_TABLE_OWNER_PID, 0)) {
            let t = buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID;
            let rows: &[MIB_UDPROW_OWNER_PID] =
                std::slice::from_raw_parts((*t).table.as_ptr(), (*t).dwNumEntries as usize);
            out.extend(
                rows.iter()
                    .filter(|r| net_port(r.dwLocalPort) == port)
                    .map(|r| (IpAddr::V4(Ipv4Addr::from(r.dwLocalAddr.to_ne_bytes())), r.dwOwningPid)),
            );
        }
        if let Some(buf) = fetch_table(|p, s| GetExtendedUdpTable(p, s, 0, AF_INET6, UDP_TABLE_OWNER_PID, 0)) {
            let t = buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID;
            let rows: &[MIB_UDP6ROW_OWNER_PID] =
                std::slice::from_raw_parts((*t).table.as_ptr(), (*t).dwNumEntries as usize);
            out.extend(
                rows.iter()
                    .filter(|r| net_port(r.dwLocalPort) == port)
                    .map(|r| (IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)), r.dwOwningPid)),
            );
        }
    }
    out
}

/// The socket that answers for `addr`: one bound to it, or else one bound
/// to every address (an IPv6 one may take IPv4 too).
fn owner_of(owners: &[(IpAddr, u32)], addr: IpAddr) -> Option<u32> {
    let bound = |want: IpAddr| owners.iter().find(|(a, _)| *a == want).map(|&(_, pid)| pid);
    bound(addr)
        .or_else(|| addr.is_ipv4().then(|| bound(Ipv4Addr::UNSPECIFIED.into())).flatten())
        .or_else(|| bound(Ipv6Addr::UNSPECIFIED.into()))
}

/// The processes on this machine that Windows sends its name lookups to: ad
/// blockers, encrypted-DNS proxies and some VPNs work this way.
pub fn local_dns_pids() -> Vec<u32> {
    let mut servers = dns_servers();
    if servers.iter().any(|a| !a.is_loopback()) {
        let own = onlink_prefixes();
        servers.retain(|a| a.is_loopback() || own.iter().any(|(o, _)| o == a));
    }
    if servers.is_empty() {
        return Vec::new();
    }
    let owners = udp_owners(53);
    let mut pids: Vec<u32> = servers.into_iter().filter_map(|a| owner_of(&owners, a)).collect();
    pids.sort_unstable();
    pids.dedup();
    pids
}

/// True when this process runs with administrator rights: elevated through
/// UAC, or as an administrator with UAC switched off. Only such a process can
/// open the control pipe.
pub fn is_elevated() -> bool {
    use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut TOKEN_ELEVATION as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

/// Makes a path absolute relative to the caller's directory, since the
/// service has a different working directory, and drops the `\?\` prefix
/// that canonicalising adds.
pub fn resolve_path(path: &str) -> Result<String, String> {
    if path.eq_ignore_ascii_case(crate::config::SYSTEM_APP) {
        return Ok(crate::config::SYSTEM_APP.to_string());
    }
    let full = std::fs::canonicalize(path).map_err(|e| format!("{path}: {e}"))?;
    Ok(crate::config::strip_verbatim(&full.to_string_lossy()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether this process's token gets the "match filter" right from `sd`,
    /// which is how WFP decides an `ALE_USER_ID` condition.
    fn passes(sd: &[u8]) -> bool {
        use windows_sys::Win32::Security::{
            AccessCheck, DuplicateToken, SecurityIdentification, GENERIC_MAPPING, PRIVILEGE_SET, TOKEN_DUPLICATE,
            TOKEN_QUERY,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        unsafe {
            let (mut token, mut copy): (HANDLE, HANDLE) = (null_mut(), null_mut());
            assert_ne!(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut token), 0);
            assert_ne!(DuplicateToken(token, SecurityIdentification, &mut copy), 0);
            let mapping: GENERIC_MAPPING = std::mem::zeroed();
            let mut privileges = [0u64; 32];
            let mut len = size_of_val(&privileges) as u32;
            let (mut granted, mut ok) = (0, 0);
            let rc = AccessCheck(
                sd.as_ptr() as _,
                copy,
                1,
                &mapping,
                privileges.as_mut_ptr() as *mut PRIVILEGE_SET,
                &mut len,
                &mut granted,
                &mut ok,
            );
            let error = last_error();
            CloseHandle(copy);
            CloseHandle(token);
            assert_ne!(rc, 0, "AccessCheck failed (error {error})");
            ok != 0
        }
    }

    #[test]
    fn a_signed_in_user_passes_the_user_check_but_not_a_service_check() {
        // A build server may run tests as a service, which is not signed in.
        let signed_in = unsafe {
            let mut sid = [0u64; 9];
            let mut len = size_of_val(&sid) as u32;
            use windows_sys::Win32::Security::{CheckTokenMembership, CreateWellKnownSid, WinInteractiveSid};
            assert_ne!(CreateWellKnownSid(WinInteractiveSid, null_mut(), sid.as_mut_ptr().cast(), &mut len), 0);
            let mut member = 0;
            assert_ne!(CheckTokenMembership(null_mut(), sid.as_mut_ptr().cast(), &mut member), 0);
            member != 0
        };
        assert_eq!(passes(&signed_in_user_sd().unwrap()), signed_in);
        // Why a rule for the service does not match while it acts as a user.
        assert!(!passes(&service_sd("wuauserv").unwrap()));
        assert!(!passes(&service_sd("BITS").unwrap()));
    }

    #[test]
    fn the_socket_bound_to_the_address_answers_before_a_general_one() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let owners = [(ip("0.0.0.0"), 1), (ip("127.0.0.1"), 2), (ip("::"), 3)];
        assert_eq!(owner_of(&owners, ip("127.0.0.1")), Some(2));
        assert_eq!(owner_of(&owners, ip("127.0.0.53")), Some(1));
        assert_eq!(owner_of(&owners, ip("::1")), Some(3));
        assert_eq!(owner_of(&owners[2..], ip("127.0.0.1")), Some(3), "a dual-stack socket");
        assert_eq!(owner_of(&owners[..2], ip("::1")), None);
    }

    /// Shows what this machine has; there is nothing to compare it with.
    #[test]
    fn dns_servers_can_be_read() {
        eprintln!("DNS servers: {:?}", dns_servers());
        for pid in local_dns_pids() {
            eprintln!("answered on this machine by {pid}: {:?}", process_path(pid));
        }
    }

    #[test]
    fn people_are_told_from_service_accounts() {
        for sid in ["S-1-5-21-1-2-3-1000", "S-1-12-1-1-2-3-4"] {
            assert!(is_user_sid(sid), "{sid}");
        }
        for sid in ["S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-80-1-2-3-4-5"] {
            assert!(!is_user_sid(sid), "{sid}");
        }
        assert_eq!(unsafe { sid_to_string(null_mut()) }, None);
    }

    #[test]
    fn resolved_paths_have_no_verbatim_prefix() {
        let notepad = format!(r"{}\System32\notepad.exe", windows_dir());
        let resolved = resolve_path(&notepad).unwrap();
        assert!(!resolved.starts_with(r"\\"), "{resolved}");
        assert!(crate::config::eq_ignore_case(&resolved, &notepad), "{resolved}");
        // The checks that rely on a plain path see it as the system file it is.
        assert!(path_protected(&resolved), "{resolved}");
        assert!(is_svchost(&resolve_path(&system_svchost()).unwrap()));
    }

    #[test]
    fn resolved_paths_in_versioned_folders_become_patterns() {
        let root = std::env::temp_dir().join(format!("phoswire-resolve-{}", std::process::id()));
        let dir = root.join("App").join("1.2.3");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("app.exe"), b"").unwrap();
        let resolved = resolve_path(&dir.join("app.exe").to_string_lossy()).unwrap();
        let pattern = crate::config::version_pattern(&resolved);
        std::fs::remove_dir_all(&root).unwrap();
        let pattern = pattern.expect("a resolved path in a versioned folder must give a pattern");
        assert!(pattern.ends_with(r"\App\*\app.exe"), "{pattern}");
        assert!(crate::config::path_matches(&pattern, &resolved));
    }
}
