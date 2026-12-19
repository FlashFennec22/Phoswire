//! What the windows that need administrator rights (the whitelist and the
//! blocklists) have in common: starting themselves again through UAC,
//! finding a copy already open, and asking the user things.

use std::mem::{size_of, zeroed};
use std::ptr::null;

use phoswire::config;
use phoswire::ipc::{self, Reply, Request};
use phoswire::win::{self, wide};
use windows_sys::core::{w, PCWSTR};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::UI::Shell::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

/// Added when this program restarts itself through UAC, so that a start that
/// still lacks administrator rights reports it rather than trying again.
pub const RELAUNCHED_ARG: &str = "--elevated";

/// Opens the window `arg` stands for, from the tray menu: brings up the one
/// already open, or starts it with administrator rights (Windows asks
/// through UAC). `what` names the window in an error.
pub fn open(owner: HWND, class: PCWSTR, arg: &str, what: &str) {
    if let Some(window) = existing_window(class) {
        bring_up(window);
        return;
    }
    if let Err(e) = launch_elevated(owner, arg, what) {
        message(owner, &e, MB_ICONERROR);
    }
}

/// The start of `phoswire-tray <arg>`: true if this copy has administrator
/// rights and no such window is open yet, so it should show its own.
/// Otherwise it asks for those rights (in a new copy) or brings up the open
/// window, and returns false.
pub fn may_run(args: &[String], class: PCWSTR, arg: &str, what: &str) -> bool {
    if !win::is_elevated() {
        if args.iter().any(|a| a == RELAUNCHED_ARG) {
            message(
                std::ptr::null_mut(),
                &format!("Managing {what} needs administrator rights, and this window was started without them."),
                MB_ICONERROR,
            );
        } else if let Err(e) = launch_elevated(std::ptr::null_mut(), arg, what) {
            message(std::ptr::null_mut(), &e, MB_ICONERROR);
        }
        return false;
    }
    if let Some(window) = existing_window(class) {
        bring_up(window);
        return false;
    }
    true
}

/// Starts `phoswire-tray <arg>` with administrator rights. Windows asks the
/// user through UAC; declining is not an error.
fn launch_elevated(owner: HWND, arg: &str, what: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot find phoswire-tray.exe: {e}"))?;
    let file = wide(&exe.to_string_lossy());
    let params = wide(&format!("{arg} {RELAUNCHED_ARG}"));
    unsafe {
        let mut info: SHELLEXECUTEINFOW = zeroed();
        info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOASYNC;
        info.hwnd = owner;
        info.lpVerb = w!("runas");
        info.lpFile = file.as_ptr();
        info.lpParameters = params.as_ptr();
        info.nShow = SW_SHOWNORMAL;
        if ShellExecuteExW(&mut info) != 0 {
            return Ok(());
        }
    }
    match win::last_error() {
        ERROR_CANCELLED => Ok(()),
        code => Err(format!("Could not start the {what} window with administrator rights (error {code}).")),
    }
}

/// The window of this class already open in this session, if any. Only a
/// window of this very program counts: any program may register the class
/// name.
fn existing_window(class: PCWSTR) -> Option<HWND> {
    let hwnd = unsafe { FindWindowW(class, null()) };
    if hwnd.is_null() {
        return None;
    }
    let mut pid = 0;
    unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    let theirs = win::process_path(pid)?;
    let ours = std::env::current_exe().ok()?;
    config::eq_ignore_case(&theirs, &ours.to_string_lossy()).then_some(hwnd)
}

fn bring_up(hwnd: HWND) {
    unsafe {
        if IsIconic(hwnd) != 0 {
            ShowWindow(hwnd, SW_RESTORE);
        }
        SetForegroundWindow(hwnd);
    }
}

pub fn message(owner: HWND, text: &str, icon: MESSAGEBOX_STYLE) -> MESSAGEBOX_RESULT {
    let text = wide(text);
    unsafe { MessageBoxW(owner, text.as_ptr(), w!("Phoswire"), MB_OK | icon) }
}

/// A yes/no question, No being the default.
pub fn ask(owner: HWND, text: &str) -> bool {
    let text = wide(text);
    let answer =
        unsafe { MessageBoxW(owner, text.as_ptr(), w!("Phoswire"), MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) };
    answer == IDYES
}

/// Sends one change to the service; the message of its answer, or why not.
pub fn change(req: &Request) -> Result<String, String> {
    match ipc::request(req)? {
        Reply::Done { message } => Ok(message),
        Reply::Error { message } => Err(message),
        _ => Err("unexpected answer from the service".into()),
    }
}

/// "just now", "5m ago", "3h ago", "2d ago".
pub fn age(then: u64) -> String {
    let secs = config::now().saturating_sub(then);
    match secs {
        0..=59 => "just now".into(),
        60..=3599 => format!("{}m ago", secs / 60),
        3600..=86_399 => format!("{}h ago", secs / 3600),
        _ => format!("{}d ago", secs / 86_400),
    }
}
