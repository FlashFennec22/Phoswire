//! The blocklists window: lists every IP blocklist, and lets an
//! administrator add one (a built-in list, a list downloaded from a URL, or
//! a file imported once), download the downloaded ones now, or remove them.
//!
//! Like the whitelist window it runs in its own copy of this program with
//! administrator rights (`phoswire-tray --blocklists`, started from the tray
//! menu through UAC), and changes the lists over the control pipe, exactly
//! as `phoswire blocklist` does in an elevated terminal.
//!
//! A download takes seconds, and the service answers one client at a time
//! while it runs, so changes are sent from a thread of their own and the
//! window stops asking for the lists until the answer is in.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::mem::{size_of, zeroed};
use std::path::Path;
use std::ptr::{null, null_mut};

use phoswire::blocklist;
use phoswire::config::{self, BlocklistInfo};
use phoswire::ipc::{self, Reply, Request};
use phoswire::win::{self, wide};
use windows_sys::core::{w, PCWSTR};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::Com::{CoInitializeEx, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::Dialogs::*;
use windows_sys::Win32::UI::Controls::*;
use windows_sys::Win32::UI::HiDpi::*;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus, VK_DELETE};
use windows_sys::Win32::UI::Shell::SetWindowSubclass;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::admin::{self, age, ask, change, message};
use crate::theme;

/// Command-line switch that opens this window instead of the tray.
pub const ARG: &str = "--blocklists";

const CLASS: PCWSTR = w!("PhoswireBlocklistWindow");
const PROMPT_CLASS: PCWSTR = w!("PhoswireBlocklistPrompt");
const TITLE: &str = "Phoswire \u{2014} blocklists";

const ID_LIST: usize = 300;
const ID_STATUS: usize = 301;
const ID_ADD: usize = 302;
const ID_UPDATE: usize = 303;
const ID_REMOVE: usize = 304;
// The "Add list" menu.
const IDM_URL: usize = 1;
const IDM_FILE: usize = 2;
/// Built-in list `i` of `blocklist::PRESETS` is `IDM_PRESET + i`.
const IDM_PRESET: usize = 100;

const TIMER_REFRESH: usize = 1;
/// Picks up scheduled downloads and changes made elsewhere while open.
const REFRESH_MS: u32 = 5000;

const WM_RETHEME: u32 = WM_APP + 1;
const WM_REFRESH: u32 = WM_APP + 2;
/// A change sent on the worker thread has been answered; `lParam` is a
/// `Box<Outcome>`.
const WM_JOB_DONE: u32 = WM_APP + 3;

// Static-control styles (not in the windows-sys features used here).
const SS_LEFTNOWORDWRAP: u32 = 0xc;
const SS_CENTERIMAGE: u32 = 0x200;
const SS_ENDELLIPSIS: u32 = 0x4000;

/// (title, width at 96 dpi)
const COLUMNS: [(&str, i32); 6] =
    [("Name", 150), ("Entries", 70), ("Source", 280), ("Updated", 80), ("Updates", 170), ("Notes", 380)];

/// Text colour of a list whose last download failed.
const ERROR_LIGHT: COLORREF = 0x001c_2bc4; // rgb(0xc4, 0x2b, 0x1c)
const ERROR_DARK: COLORREF = 0x00a4_99ff; // rgb(0xff, 0x99, 0xa4)

struct Lists {
    hwnd: HWND,
    status: HWND,
    add: HWND,
    update: HWND,
    remove: HWND,
    list: HWND,
    font: HFONT,
    dpi: u32,
    /// The lists as last read from the service, in the order shown. A row's
    /// `lParam` is its index here.
    lists: Vec<BlocklistInfo>,
    /// Why the last download of a list failed, by name.
    errors: BTreeMap<String, String>,
    /// Filters made from all lists merged.
    filters: usize,
    /// What the list was built from, to rebuild only on change.
    shown: Option<String>,
    /// Why the service could not be asked, if it could not.
    error: Option<String>,
    /// The outcome of the last change, shown next to the count.
    note: Option<String>,
    /// What is being done on the worker thread, while it is.
    busy: Option<String>,
}

thread_local! {
    static LISTS: RefCell<Option<Lists>> = const { RefCell::new(None) };
}

/// Runs `f` on the window state, unless it is not set up yet or already in
/// use further up the stack (list-view calls and dialogs send messages back
/// to the window while they run).
fn with_lists<R>(f: impl FnOnce(&mut Lists) -> R) -> Option<R> {
    LISTS.with(|l| l.try_borrow_mut().ok().and_then(|mut l| l.as_mut().map(f)))
}

/// From the tray menu: brings up the blocklists window, starting it with
/// administrator rights (Windows asks through UAC) if it is not open yet.
pub fn open(owner: HWND) {
    admin::open(owner, CLASS, ARG, "blocklists");
}

/// `phoswire-tray --blocklists`: shows the blocklists window until it is
/// closed.
pub fn run(args: &[String]) {
    unsafe {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        if !admin::may_run(args, CLASS, ARG, "blocklists") {
            return;
        }

        // The file dialog is built on COM and wants a single-threaded apartment.
        CoInitializeEx(null(), (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32);
        let icc = INITCOMMONCONTROLSEX {
            dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES,
        };
        InitCommonControlsEx(&icc);

        let instance = GetModuleHandleW(null());
        let (big_icon, small_icon) = crate::icon::pair();
        for (class, proc) in [(CLASS, wndproc as WndProc), (PROMPT_CLASS, prompt_proc as WndProc)] {
            let wc = WNDCLASSEXW {
                cbSize: size_of::<WNDCLASSEXW>() as u32,
                lpfnWndProc: Some(proc),
                hInstance: instance,
                hIcon: big_icon,
                hIconSm: small_icon,
                hCursor: LoadCursorW(null_mut(), IDC_ARROW),
                hbrBackground: (COLOR_WINDOW + 1) as usize as HBRUSH,
                lpszClassName: class,
                ..zeroed()
            };
            RegisterClassExW(&wc);
        }

        let title = wide(TITLE);
        let hwnd = CreateWindowExW(
            0,
            CLASS,
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            null_mut(),
            null_mut(),
            instance,
            null(),
        );
        if hwnd.is_null() {
            return;
        }
        let dpi = GetDpiForWindow(hwnd).max(96);
        let scale = |v: i32| v * dpi as i32 / 96;
        SetWindowPos(hwnd, null_mut(), 0, 0, scale(1040), scale(420), SWP_NOMOVE | SWP_NOZORDER);

        let child = |class: PCWSTR, text: &str, style: u32, id: usize| child(hwnd, class, text, style, id, 0);
        let status = child(
            w!("STATIC"),
            "Reading the blocklists\u{2026}",
            SS_LEFTNOWORDWRAP | SS_CENTERIMAGE | SS_ENDELLIPSIS,
            ID_STATUS,
        );
        let add = child(w!("BUTTON"), "Add list\u{2026}", WS_TABSTOP | BS_PUSHBUTTON as u32, ID_ADD);
        let update = child(w!("BUTTON"), "Update now", WS_TABSTOP | BS_PUSHBUTTON as u32, ID_UPDATE);
        let remove = child(w!("BUTTON"), "Remove", WS_TABSTOP | BS_PUSHBUTTON as u32, ID_REMOVE);
        let list = child(WC_LISTVIEWW, "", WS_TABSTOP | LVS_REPORT | LVS_SHOWSELALWAYS, ID_LIST);
        let ex = LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_LABELTIP;
        SendMessageW(list, LVM_SETEXTENDEDLISTVIEWSTYLE, ex as WPARAM, ex as LPARAM);
        for (i, (title, _)) in COLUMNS.iter().enumerate() {
            let mut text = wide(title);
            let mut col: LVCOLUMNW = zeroed();
            col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM | LVCF_FMT;
            // Counts line up on the right.
            col.fmt = if i == 1 { LVCFMT_RIGHT } else { LVCFMT_LEFT };
            col.pszText = text.as_mut_ptr();
            col.iSubItem = i as i32;
            SendMessageW(list, LVM_INSERTCOLUMNW, i, &col as *const _ as LPARAM);
        }
        SetWindowSubclass(list, Some(theme::list_subclass), 1, 0);

        let state = Lists {
            hwnd,
            status,
            add,
            update,
            remove,
            list,
            font: null_mut(),
            dpi,
            lists: Vec::new(),
            errors: BTreeMap::new(),
            filters: 0,
            shown: None,
            error: None,
            note: None,
            busy: None,
        };
        LISTS.with(|l| *l.borrow_mut() = Some(state));
        with_lists(|l| {
            l.apply_font();
            l.set_column_widths();
            l.apply_theme();
            l.layout();
            l.refresh();
        });
        SetTimer(hwnd, TIMER_REFRESH, REFRESH_MS, None);

        ShowWindow(hwnd, SW_SHOWNORMAL);
        SetForegroundWindow(hwnd);
        SetFocus(list);

        let mut msg: MSG = zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            if IsDialogMessageW(hwnd, &msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}

type WndProc = unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT;

/// A control in `parent`, placed later by its layout.
fn child(parent: HWND, class: PCWSTR, text: &str, style: u32, id: usize, ex_style: u32) -> HWND {
    let text = wide(text);
    unsafe {
        CreateWindowExW(
            ex_style,
            class,
            text.as_ptr(),
            WS_CHILD | WS_VISIBLE | style,
            0,
            0,
            0,
            0,
            parent,
            id as HMENU,
            GetModuleHandleW(null()),
            null(),
        )
    }
}

fn window_text(hwnd: HWND) -> String {
    unsafe {
        let len = GetWindowTextLengthW(hwnd);
        let mut buf = vec![0u16; len as usize + 1];
        let got = GetWindowTextW(hwnd, buf.as_mut_ptr(), len + 1);
        String::from_utf16_lossy(&buf[..got.max(0) as usize])
    }
}

/// The message font for `dpi`, set on every control in `controls`.
fn message_font(dpi: u32, controls: &[HWND]) -> HFONT {
    unsafe {
        let mut metrics: NONCLIENTMETRICSW = zeroed();
        metrics.cbSize = size_of::<NONCLIENTMETRICSW>() as u32;
        SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS, metrics.cbSize, &mut metrics as *mut _ as *mut _, 0, dpi);
        let font = CreateFontIndirectW(&metrics.lfMessageFont);
        for &c in controls {
            SendMessageW(c, WM_SETFONT, font as WPARAM, 1);
        }
        font
    }
}

impl Lists {
    fn scale(&self, v: i32) -> i32 {
        v * self.dpi as i32 / 96
    }

    fn apply_font(&mut self) {
        let font = message_font(self.dpi, &[self.status, self.add, self.update, self.remove, self.list]);
        if !self.font.is_null() {
            unsafe { DeleteObject(self.font as HGDIOBJ) };
        }
        self.font = font;
    }

    fn set_column_widths(&self) {
        for (i, (_, width)) in COLUMNS.iter().enumerate() {
            unsafe { SendMessageW(self.list, LVM_SETCOLUMNWIDTH, i, self.scale(*width) as LPARAM) };
        }
    }

    /// Takes up the light or dark theme Windows asks for now.
    fn apply_theme(&mut self) {
        let theme = theme::reload();
        theme.apply_title_bar(self.hwnd);
        for button in [self.add, self.update, self.remove] {
            theme.apply_button(button);
        }
        unsafe {
            let header = SendMessageW(self.list, LVM_GETHEADER, 0, 0) as HWND;
            let (list_style, header_style) = match theme.control_style() {
                Some(dark) => (dark, w!("DarkMode_ItemsView")),
                None => (w!("Explorer"), null()),
            };
            SetWindowTheme(self.list, list_style, null());
            SetWindowTheme(header, header_style, null());
            SendMessageW(self.list, LVM_SETBKCOLOR, 0, theme.background as LPARAM);
            SendMessageW(self.list, LVM_SETTEXTBKCOLOR, 0, theme.background as LPARAM);
            SendMessageW(self.list, LVM_SETTEXTCOLOR, 0, theme.text as LPARAM);
            RedrawWindow(self.hwnd, null(), null_mut(), RDW_INVALIDATE | RDW_ERASE | RDW_FRAME | RDW_ALLCHILDREN);
        }
    }

    fn layout(&self) {
        unsafe {
            let mut rc: RECT = zeroed();
            GetClientRect(self.hwnd, &mut rc);
            let s = |v| self.scale(v);
            let (margin, bar, button) = (s(10), s(28), s(100));
            let mut x = rc.right - margin - button;
            MoveWindow(self.remove, x, margin, button, bar, 1);
            x -= s(6) + button;
            MoveWindow(self.update, x, margin, button, bar, 1);
            x -= s(6) + button;
            MoveWindow(self.add, x, margin, button, bar, 1);
            MoveWindow(self.status, margin, margin, (x - s(12) - margin).max(0), bar, 1);
            let top = margin + bar + s(8);
            MoveWindow(self.list, 0, top, rc.right, (rc.bottom - top).max(0), 1);
        }
    }

    /// Reads the lists again, and rebuilds the view if anything shown in it
    /// changed. Skipped while a change is running: the service answers one
    /// client at a time, and would keep this one waiting.
    fn refresh(&mut self) {
        if self.busy.is_some() {
            return;
        }
        match ipc::request(&Request::Blocklists) {
            Ok(Reply::Blocklists { lists, filters, errors }) => {
                self.error = None;
                self.filters = filters;
                // Ages and next checks are shown to the minute.
                let answer = format!(
                    "{}|{}|{}",
                    serde_json::to_string(&lists).unwrap_or_default(),
                    serde_json::to_string(&errors).unwrap_or_default(),
                    config::now() / 60
                );
                if self.shown.as_deref() != Some(answer.as_str()) {
                    self.shown = Some(answer);
                    self.errors = errors;
                    self.rebuild(lists);
                }
            }
            Ok(Reply::Error { message }) => self.lost(message),
            Ok(_) => self.lost("unexpected answer from the service".into()),
            Err(e) => self.lost(e),
        }
        self.update_status();
        self.update_buttons();
    }

    fn lost(&mut self, why: String) {
        self.error = Some(why);
        if self.shown.take().is_some() {
            self.errors.clear();
            self.rebuild(Vec::new());
        }
    }

    fn rebuild(&mut self, mut lists: Vec<BlocklistInfo>) {
        let selected: Vec<String> = self.selected().iter().map(|&i| self.lists[i].name.clone()).collect();
        lists.sort_by_cached_key(|b| b.name.to_lowercase());
        self.lists = lists;
        let now = config::now();
        unsafe {
            SendMessageW(self.list, WM_SETREDRAW, 0, 0);
            SendMessageW(self.list, LVM_DELETEALLITEMS, 0, 0);
            let mut first_selected = None;
            for (i, b) in self.lists.iter().enumerate() {
                let texts = row_texts(b, self.errors.get(&b.name), now);
                let mut first = wide(&texts[0]);
                let mut item: LVITEMW = zeroed();
                item.mask = LVIF_TEXT | LVIF_PARAM;
                item.iItem = i as i32;
                item.pszText = first.as_mut_ptr();
                item.lParam = i as isize;
                let index = SendMessageW(self.list, LVM_INSERTITEMW, 0, &item as *const _ as LPARAM) as i32;
                if index < 0 {
                    continue;
                }
                for (col, text) in texts.iter().enumerate().skip(1) {
                    let mut text = wide(text);
                    let mut sub: LVITEMW = zeroed();
                    sub.iSubItem = col as i32;
                    sub.pszText = text.as_mut_ptr();
                    SendMessageW(self.list, LVM_SETITEMTEXTW, index as WPARAM, &sub as *const _ as LPARAM);
                }
                if selected.contains(&b.name) {
                    let mut state: LVITEMW = zeroed();
                    state.stateMask = LVIS_SELECTED;
                    state.state = LVIS_SELECTED;
                    SendMessageW(self.list, LVM_SETITEMSTATE, index as WPARAM, &state as *const _ as LPARAM);
                    first_selected.get_or_insert(index);
                }
            }
            if let Some(index) = first_selected {
                SendMessageW(self.list, LVM_ENSUREVISIBLE, index as WPARAM, 0);
            }
            SendMessageW(self.list, WM_SETREDRAW, 1, 0);
            InvalidateRect(self.list, null(), 1);
        }
    }

    /// Indexes into `lists` of the selected rows.
    fn selected(&self) -> Vec<usize> {
        let mut out = Vec::new();
        let mut index = -1i32;
        loop {
            index = unsafe { SendMessageW(self.list, LVM_GETNEXTITEM, index as WPARAM, LVNI_SELECTED as LPARAM) }
                as i32;
            if index < 0 {
                break;
            }
            if let Some(i) = self.row_index(index) {
                out.push(i);
            }
        }
        out
    }

    /// The index into `lists` of the row shown at `index`.
    fn row_index(&self, index: i32) -> Option<usize> {
        let mut item: LVITEMW = unsafe { zeroed() };
        item.mask = LVIF_PARAM;
        item.iItem = index;
        unsafe { SendMessageW(self.list, LVM_GETITEMW, 0, &mut item as *mut _ as LPARAM) };
        usize::try_from(item.lParam).ok().filter(|&i| i < self.lists.len())
    }

    fn selected_lists(&self) -> Vec<BlocklistInfo> {
        self.selected().into_iter().map(|i| self.lists[i].clone()).collect()
    }

    fn update_status(&self) {
        let text = match (&self.busy, &self.error, &self.note) {
            (Some(busy), _, _) => busy.clone(),
            (None, Some(e), _) => format!("Not connected: {e}"),
            (None, None, note) => {
                let n = self.lists.len();
                let count = if n == 0 {
                    "No blocklists yet. \u{201c}Add list\u{201d} offers Spamhaus DROP, the recommended one.".to_string()
                } else {
                    format!("{n} blocklist{}, {} filters in force", if n == 1 { "" } else { "s" }, thousands(self.filters as u64))
                };
                match note {
                    Some(note) => format!("{count}  \u{00b7}  {note}"),
                    None => count,
                }
            }
        };
        let text = wide(&text);
        unsafe { SetWindowTextW(self.status, text.as_ptr()) };
    }

    fn update_buttons(&self) {
        let ready = self.error.is_none() && self.busy.is_none();
        let selected = self.selected_lists();
        let downloaded = selected.iter().any(|b| b.downloaded());
        unsafe {
            EnableWindow(self.add, ready as i32);
            EnableWindow(self.update, (ready && downloaded) as i32);
            EnableWindow(self.remove, (ready && !selected.is_empty()) as i32);
        }
    }

    fn on_dpi_changed(&mut self, dpi: u32, suggested: &RECT) {
        self.dpi = dpi;
        self.apply_font();
        self.set_column_widths();
        unsafe {
            SetWindowPos(
                self.hwnd,
                null_mut(),
                suggested.left,
                suggested.top,
                suggested.right - suggested.left,
                suggested.bottom - suggested.top,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
        self.layout();
    }
}

fn row_texts(b: &BlocklistInfo, error: Option<&String>, now: u64) -> [String; 6] {
    let notes = match error {
        Some(e) => format!("Last download failed: {e}"),
        None => b
            .notice
            .clone()
            .or_else(|| b.preset.as_deref().and_then(blocklist::preset).map(|p| p.credit.to_string()))
            .unwrap_or_default(),
    };
    [b.name.clone(), thousands(b.entries as u64), b.source.clone(), age(b.updated), updates(b, now), notes]
}

/// How a list is kept up to date.
fn updates(b: &BlocklistInfo, now: u64) -> String {
    if !b.downloaded() {
        return "imported once".into();
    }
    let next = blocklist::next_check(&b.name, b.updated, b.checked);
    if next <= now {
        "daily \u{00b7} due now".into()
    } else {
        format!("daily \u{00b7} next in {}", span(next - now))
    }
}

/// "45m" or "5h 03m".
fn span(secs: u64) -> String {
    let minutes = secs.div_ceil(60);
    if minutes < 60 {
        format!("{minutes}m")
    } else {
        format!("{}h {:02}m", minutes / 60, minutes % 60)
    }
}

/// 12345 as "12,345".
fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// A name for a list imported from `path`: its file name without the
/// extension, cut down to what a list name may hold.
fn name_from_file(path: &str) -> String {
    let stem = Path::new(path).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let name: String = stem
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .take(64)
        .collect();
    name.trim_matches('_').to_string()
}

/// Everything known about one list, for its details box.
fn details(b: &BlocklistInfo, error: Option<&String>, now: u64) -> String {
    let mut lines = vec![
        format!("Blocklist `{}`", b.name),
        String::new(),
        format!("Source: {}", b.source),
        format!(
            "Entries: {} (private and reserved ranges dropped, overlaps merged)",
            thousands(b.entries as u64)
        ),
        format!("Updated: {} UTC ({})", blocklist::utc_date(b.updated), age(b.updated)),
    ];
    if b.downloaded() {
        let next = blocklist::next_check(&b.name, b.updated, b.checked);
        lines.push(if next <= now {
            "Downloaded daily; the next check is due now.".into()
        } else {
            format!("Downloaded daily; the next check is in {}.", span(next - now))
        });
    } else {
        lines.push("Imported once from a file. Add it again under the same name to replace it.".into());
    }
    if let Some(e) = error {
        lines.push(String::new());
        lines.push(format!("The last download failed, so the copy above stays in force:\n{e}"));
    }
    if let Some(notice) = &b.notice {
        lines.push(String::new());
        lines.push(notice.clone());
    }
    if let Some(p) = b.preset.as_deref().and_then(blocklist::preset) {
        lines.push(String::new());
        lines.push(p.credit.to_string());
    }
    lines.join("\n")
}

fn show_details(index: i32) {
    let Some((hwnd, text)) = with_lists(|l| {
        let b = &l.lists[l.row_index(index)?];
        Some((l.hwnd, details(b, l.errors.get(&b.name), config::now())))
    })
    .flatten() else {
        return;
    };
    message(hwnd, &text, MB_ICONINFORMATION);
}

// ---- Changes, sent on a thread of their own ---------------------------------

enum Job {
    Add { name: String, path: Option<String>, url: Option<String> },
    Update { names: Vec<String>, force: bool },
    Remove { names: Vec<String> },
}

/// What the service said to a job: the message of each change that went
/// through, and the list name and reason of each that did not.
struct Outcome {
    verb: &'static str,
    done: Vec<String>,
    failed: Vec<(String, String)>,
}

impl Job {
    /// Shown in the status line while it runs.
    fn describe(&self) -> String {
        match self {
            Job::Add { name, path: Some(_), .. } => format!("Importing `{name}`\u{2026}"),
            Job::Add { name, .. } => format!("Downloading `{name}`\u{2026} this can take a few seconds."),
            Job::Update { names, .. } => {
                format!("Downloading {}\u{2026} this can take a few seconds.", quoted(names))
            }
            Job::Remove { names } => format!("Removing {}\u{2026}", quoted(names)),
        }
    }

    fn run(self) -> Outcome {
        let (verb, requests): (_, Vec<(String, Request)>) = match self {
            Job::Add { name, path, url } => ("added", vec![(name.clone(), Request::BlocklistAdd { name, path, url })]),
            Job::Update { names, force } => (
                "updated",
                names.into_iter().map(|n| (n.clone(), Request::BlocklistUpdate { name: Some(n), force })).collect(),
            ),
            Job::Remove { names } => {
                ("removed", names.into_iter().map(|n| (n.clone(), Request::BlocklistRemove { name: n })).collect())
            }
        };
        let mut outcome = Outcome { verb, done: Vec::new(), failed: Vec::new() };
        for (name, req) in requests {
            match change(&req) {
                Ok(message) => outcome.done.push(message),
                // A download's failure comes back as "failed: <why>".
                Err(e) => outcome.failed.push((name, e.strip_prefix("failed: ").unwrap_or(&e).to_string())),
            }
        }
        outcome
    }
}

fn quoted(names: &[String]) -> String {
    match names {
        [one] => format!("`{one}`"),
        many => format!("{} lists", many.len()),
    }
}

/// Starts `job` on a thread of its own; `WM_JOB_DONE` brings back its outcome.
fn start(job: Job) {
    let Some(hwnd) = with_lists(|l| {
        l.busy = Some(job.describe());
        l.note = None;
        l.update_status();
        l.update_buttons();
        l.hwnd as usize
    }) else {
        return;
    };
    std::thread::spawn(move || {
        let outcome = Box::into_raw(Box::new(job.run()));
        // The window may have been closed meanwhile; the change went through
        // all the same.
        if unsafe { PostMessageW(hwnd as HWND, WM_JOB_DONE, 0, outcome as LPARAM) } == 0 {
            drop(unsafe { Box::from_raw(outcome) });
        }
    });
}

/// Shows what came of a job: in the status line when all went well,
/// otherwise in a message box. A download held back because the list
/// changed size too much is offered again, to be accepted anyway.
fn finished(outcome: Outcome) {
    let note = match outcome.done.as_slice() {
        [] => None,
        [one] => one.lines().next().map(str::to_string),
        many => Some(format!("{} lists {}", many.len(), outcome.verb)),
    };
    let Some(hwnd) = with_lists(|l| {
        l.busy = None;
        l.note = note;
        l.refresh();
        l.hwnd
    }) else {
        return;
    };

    // `finish_fetch` in the service ends this refusal by pointing at
    // `blocklist update --force`.
    let (held, failed): (Vec<_>, Vec<_>) = outcome.failed.into_iter().partition(|(_, e)| e.contains("--force"));
    if !failed.is_empty() {
        let text: Vec<String> = failed.iter().map(|(name, e)| format!("{name}: {e}")).collect();
        message(hwnd, &format!("Not everything could be {}:\n\n{}", outcome.verb, text.join("\n\n")), MB_ICONERROR);
    }
    if held.is_empty() {
        return;
    }
    let text: Vec<String> = held
        .iter()
        .map(|(name, e)| format!("{name}: {}", e.split(';').next().unwrap_or(e)))
        .collect();
    let question = format!(
        "{}\n\nA list that suddenly shrinks or grows this much is more often broken or tampered with than real, \
         so the list in force was kept.\n\nAccept the new {} anyway?",
        text.join("\n"),
        if held.len() == 1 { "copy" } else { "copies" }
    );
    if ask(hwnd, &question) {
        start(Job::Update { names: held.into_iter().map(|(n, _)| n).collect(), force: true });
    }
}

// ---- The buttons --------------------------------------------------------------

/// "Add list…": a menu of the ways to add one, under the button.
fn add_menu() {
    let Some((hwnd, add, have)) = with_lists(|l| {
        let have: Vec<String> = l.lists.iter().map(|b| b.name.clone()).collect();
        (l.hwnd, l.add, have)
    }) else {
        return;
    };
    let chosen = unsafe {
        let menu = CreatePopupMenu();
        for (i, p) in blocklist::PRESETS.iter().enumerate() {
            let added = have.iter().any(|n| n == p.name);
            let label = wide(&if added {
                format!("{} (built in) \u{2014} added", p.title)
            } else {
                format!("{} (built in, recommended)", p.title)
            });
            let flags = if added { MF_STRING | MF_GRAYED | MF_CHECKED } else { MF_STRING };
            AppendMenuW(menu, flags, IDM_PRESET + i, label.as_ptr());
        }
        AppendMenuW(menu, MF_SEPARATOR, 0, null());
        AppendMenuW(menu, MF_STRING, IDM_URL, w!("Download from a &URL\u{2026}"));
        AppendMenuW(menu, MF_STRING, IDM_FILE, w!("Import a &file\u{2026}"));
        let mut rc: RECT = zeroed();
        GetWindowRect(add, &mut rc);
        let id = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_LEFTALIGN | TPM_TOPALIGN | TPM_LEFTBUTTON,
            rc.left,
            rc.bottom,
            0,
            hwnd,
            null(),
        );
        DestroyMenu(menu);
        id as usize
    };
    match chosen {
        0 => {}
        IDM_URL => add_url(hwnd, &have),
        IDM_FILE => add_file(hwnd, &have),
        id => {
            if let Some(p) = id.checked_sub(IDM_PRESET).and_then(|i| blocklist::PRESETS.get(i)) {
                start(Job::Add { name: p.name.into(), path: None, url: None });
            }
        }
    }
}

fn add_url(hwnd: HWND, have: &[String]) {
    let intro = "Phoswire downloads the list now and once a day from then on. It must be plain text with one \
                 address or CIDR per line, as in FireHOL\u{2019}s .netset and .ipset files, and be served over https.";
    let Some((name, url)) = prompt(hwnd, "Download a blocklist", intro, "", "URL", "", false, check_url) else {
        return;
    };
    if confirm_replace(hwnd, have, &name) {
        start(Job::Add { name, path: None, url: Some(url) });
    }
}

fn add_file(hwnd: HWND, have: &[String]) {
    let Some(file) = pick_file(hwnd) else { return };
    let path = match win::resolve_path(&file) {
        Ok(path) => path,
        Err(e) => {
            message(hwnd, &e, MB_ICONERROR);
            return;
        }
    };
    let intro = "The list is read once, now; it is not kept up to date. Private and reserved ranges in it are \
                 dropped. Importing a file under the name of a list you have replaces that list.";
    let suggested = name_from_file(&path);
    let Some((name, path)) = prompt(hwnd, "Import a blocklist", intro, &suggested, "File", &path, true, check_name)
    else {
        return;
    };
    if confirm_replace(hwnd, have, &name) {
        start(Job::Add { name, path: Some(path), url: None });
    }
}

fn confirm_replace(hwnd: HWND, have: &[String], name: &str) -> bool {
    !have.iter().any(|n| n == name)
        || ask(hwnd, &format!("There is already a blocklist named `{name}`.\n\nReplace it with the new one?"))
}

fn check_name(name: &str, _: &str) -> Result<(), String> {
    if blocklist::valid_name(name) {
        Ok(())
    } else {
        Err("A name is 1 to 64 letters, digits, \u{2018}-\u{2019} and \u{2018}_\u{2019}, with no spaces.".into())
    }
}

fn check_url(name: &str, url: &str) -> Result<(), String> {
    check_name(name, url)?;
    let lower = url.to_ascii_lowercase();
    match lower.strip_prefix("https://") {
        Some(rest) if !rest.is_empty() => Ok(()),
        _ => Err("Give the address of the list, starting with https://. Other kinds of address are not used.".into()),
    }
}

/// "Update now": downloads the selected lists that are downloaded.
fn update_selected() {
    let Some(names) = with_lists(|l| {
        l.selected_lists().into_iter().filter(|b| b.downloaded()).map(|b| b.name).collect::<Vec<_>>()
    }) else {
        return;
    };
    if !names.is_empty() {
        start(Job::Update { names, force: false });
    }
}

/// "Remove": removes the selected lists, after asking.
fn remove_selected() {
    let Some((hwnd, names, busy)) = with_lists(|l| {
        (l.hwnd, l.selected_lists().into_iter().map(|b| b.name).collect::<Vec<_>>(), l.busy.is_some())
    }) else {
        return;
    };
    if names.is_empty() || busy {
        return;
    }
    let question = match names.as_slice() {
        [one] => format!(
            "Remove the blocklist `{one}`?\n\nThe addresses on it will no longer be blocked, unless another list has them."
        ),
        many => format!(
            "Remove these {} blocklists?\n\n{}\n\nThe addresses on them will no longer be blocked, unless another list has them.",
            many.len(),
            many.join("\n")
        ),
    };
    if ask(hwnd, &question) {
        start(Job::Remove { names });
    }
}

/// The usual Windows "Open" dialog for a list file; `None` if cancelled.
fn pick_file(owner: HWND) -> Option<String> {
    let mut buf = vec![0u16; 4096];
    let filter: Vec<u16> =
        "Blocklists (*.netset;*.ipset;*.txt;*.list)\0*.netset;*.ipset;*.txt;*.list\0All files (*.*)\0*.*\0\0"
            .encode_utf16()
            .collect();
    let mut ofn: OPENFILENAMEW = unsafe { zeroed() };
    ofn.lStructSize = size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.nFilterIndex = 1;
    ofn.lpstrFile = buf.as_mut_ptr();
    ofn.nMaxFile = buf.len() as u32;
    ofn.lpstrTitle = w!("Import a blocklist into Phoswire");
    ofn.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY | OFN_NOCHANGEDIR;
    if unsafe { GetOpenFileNameW(&mut ofn) } == 0 {
        let code = unsafe { CommDlgExtendedError() };
        if code != 0 {
            message(owner, &format!("The file dialog failed (error {code:#x})."), MB_ICONERROR);
        }
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..end]))
}

// ---- The name-and-source box ------------------------------------------------

const ID_INTRO: usize = 10;
const ID_NAME_LABEL: usize = 11;
const ID_NAME: usize = 12;
const ID_SOURCE_LABEL: usize = 13;
const ID_SOURCE: usize = 14;

/// Checks what was typed in before the box closes: a message to show, and
/// the box stays open.
type Check = fn(&str, &str) -> Result<(), String>;

struct Prompt {
    hwnd: HWND,
    name: HWND,
    source: HWND,
    check: Check,
    /// Set when the box is closed: what was entered, or `None` if cancelled.
    result: Option<Option<(String, String)>>,
}

thread_local! {
    static PROMPT: RefCell<Option<Prompt>> = const { RefCell::new(None) };
}

/// A small modal box asking for a list's name and its source (`label`: a URL
/// typed in, or a file shown read-only). Returns both, trimmed, once `check`
/// accepts them; `None` if cancelled.
#[allow(clippy::too_many_arguments)]
fn prompt(
    owner: HWND,
    title: &str,
    intro: &str,
    name: &str,
    label: &str,
    source: &str,
    read_only: bool,
    check: Check,
) -> Option<(String, String)> {
    unsafe {
        let dpi = GetDpiForWindow(owner).max(96);
        let s = |v: i32| v * dpi as i32 / 96;
        let (style, ex_style) = (WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN, WS_EX_DLGMODALFRAME);
        let (width, margin, label_w, row, gap, intro_h, button_w, button_h) =
            (s(520), s(12), s(48), s(24), s(10), s(54), s(88), s(28));
        let height = margin + intro_h + gap + row + gap + row + s(18) + button_h + margin;
        let mut frame = RECT { left: 0, top: 0, right: width, bottom: height };
        AdjustWindowRectExForDpi(&mut frame, style, 0, ex_style, dpi);
        let (fw, fh) = (frame.right - frame.left, frame.bottom - frame.top);
        let mut parent: RECT = zeroed();
        GetWindowRect(owner, &mut parent);
        let x = parent.left + ((parent.right - parent.left) - fw) / 2;
        let y = parent.top + ((parent.bottom - parent.top) - fh) / 3;

        let title = wide(title);
        let hwnd = CreateWindowExW(
            ex_style,
            PROMPT_CLASS,
            title.as_ptr(),
            style,
            x.max(0),
            y.max(0),
            fw,
            fh,
            owner,
            null_mut(),
            GetModuleHandleW(null()),
            null(),
        );
        if hwnd.is_null() {
            return None;
        }
        let static_style = SS_LEFTNOWORDWRAP | SS_CENTERIMAGE;
        let intro = child(hwnd, w!("STATIC"), intro, 0, ID_INTRO, 0);
        let name_label = child(hwnd, w!("STATIC"), "Name", static_style, ID_NAME_LABEL, 0);
        let name_edit =
            child(hwnd, w!("EDIT"), name, WS_TABSTOP | ES_AUTOHSCROLL as u32, ID_NAME, WS_EX_CLIENTEDGE);
        let source_label = child(hwnd, w!("STATIC"), label, static_style, ID_SOURCE_LABEL, 0);
        let source_style = ES_AUTOHSCROLL as u32 | if read_only { ES_READONLY as u32 } else { 0 };
        let source_edit = child(hwnd, w!("EDIT"), source, WS_TABSTOP | source_style, ID_SOURCE, WS_EX_CLIENTEDGE);
        let ok = child(hwnd, w!("BUTTON"), "OK", WS_TABSTOP | BS_DEFPUSHBUTTON as u32, IDOK as usize, 0);
        let cancel = child(hwnd, w!("BUTTON"), "Cancel", WS_TABSTOP | BS_PUSHBUTTON as u32, IDCANCEL as usize, 0);
        SendMessageW(name_edit, EM_LIMITTEXT, 64, 0);
        if !read_only {
            SendMessageW(source_edit, EM_SETCUEBANNER, 0, w!("https://") as LPARAM);
        }

        let field_x = margin + label_w;
        let field_w = width - field_x - margin;
        let mut y = margin;
        MoveWindow(intro, margin, y, width - 2 * margin, intro_h, 0);
        y += intro_h + gap;
        MoveWindow(name_label, margin, y, label_w, row, 0);
        MoveWindow(name_edit, field_x, y, field_w, row, 0);
        y += row + gap;
        MoveWindow(source_label, margin, y, label_w, row, 0);
        MoveWindow(source_edit, field_x, y, field_w, row, 0);
        y += row + s(18);
        MoveWindow(cancel, width - margin - button_w, y, button_w, button_h, 0);
        MoveWindow(ok, width - margin - 2 * button_w - s(6), y, button_w, button_h, 0);

        let controls = [intro, name_label, name_edit, source_label, source_edit, ok, cancel];
        let font = message_font(dpi, &controls);
        let theme = theme::get();
        theme.apply_title_bar(hwnd);
        theme.apply_button(ok);
        theme.apply_button(cancel);
        theme.apply_edit(name_edit);
        theme.apply_edit(source_edit);

        PROMPT.with(|p| {
            *p.borrow_mut() = Some(Prompt { hwnd, name: name_edit, source: source_edit, check, result: None })
        });
        EnableWindow(owner, 0);
        ShowWindow(hwnd, SW_SHOW);
        // Start where something is still missing.
        let first = if !read_only && !name.is_empty() { source_edit } else { name_edit };
        SetFocus(first);
        SendMessageW(first, EM_SETSEL, 0, -1);

        let mut msg: MSG = zeroed();
        let mut quit = None;
        loop {
            if PROMPT.with(|p| p.borrow().as_ref().is_none_or(|p| p.result.is_some())) {
                break;
            }
            if GetMessageW(&mut msg, null_mut(), 0, 0) <= 0 {
                quit = Some(msg.wParam);
                break;
            }
            if IsDialogMessageW(hwnd, &msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        EnableWindow(owner, 1);
        DestroyWindow(hwnd);
        DeleteObject(font as HGDIOBJ);
        SetForegroundWindow(owner);
        if let Some(code) = quit {
            PostQuitMessage(code as i32);
        }
        PROMPT.with(|p| p.borrow_mut().take()).and_then(|p| p.result).flatten()
    }
}

/// OK in the name-and-source box: closes it if `check` accepts the entries.
fn prompt_ok() {
    let Some((hwnd, name_edit, source_edit, check)) =
        PROMPT.with(|p| p.borrow().as_ref().map(|p| (p.hwnd, p.name, p.source, p.check)))
    else {
        return;
    };
    let (name, source) = (window_text(name_edit).trim().to_string(), window_text(source_edit).trim().to_string());
    if let Err(e) = check(&name, &source) {
        message(hwnd, &e, MB_ICONWARNING);
        let field = if check(&name, "https://x").is_err() { name_edit } else { source_edit };
        unsafe {
            SetFocus(field);
            SendMessageW(field, EM_SETSEL, 0, -1);
        }
        return;
    }
    prompt_close(Some((name, source)));
}

fn prompt_close(result: Option<(String, String)>) {
    PROMPT.with(|p| {
        if let Some(p) = p.borrow_mut().as_mut() {
            p.result = Some(result);
        }
    });
}

unsafe extern "system" fn prompt_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_COMMAND => {
            match (wp & 0xffff) as i32 {
                IDOK => prompt_ok(),
                IDCANCEL => prompt_close(None),
                _ => {}
            }
            0
        }
        WM_CLOSE => {
            prompt_close(None);
            0
        }
        WM_ERASEBKGND => {
            let mut rc: RECT = zeroed();
            GetClientRect(hwnd, &mut rc);
            FillRect(wp as HDC, &rc, theme::get().brush);
            1
        }
        // Labels, and the read-only file box, which counts as static.
        WM_CTLCOLOREDIT | WM_CTLCOLORSTATIC => theme::get().color_edit(wp as HDC),
        WM_CTLCOLORBTN => theme::get().brush as LRESULT,
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

// ---- The window ---------------------------------------------------------------

/// Paints a list whose last download failed in red.
fn custom_draw(cd: &NMLVCUSTOMDRAW) -> LRESULT {
    match cd.nmcd.dwDrawStage {
        CDDS_PREPAINT => CDRF_NOTIFYITEMDRAW as LRESULT,
        CDDS_ITEMPREPAINT => {
            let failed = with_lists(|l| {
                usize::try_from(cd.nmcd.lItemlParam)
                    .ok()
                    .and_then(|i| l.lists.get(i))
                    .is_some_and(|b| l.errors.contains_key(&b.name))
            })
            .unwrap_or(false);
            if failed {
                // The struct is the list's own, to be written to.
                let cd = cd as *const NMLVCUSTOMDRAW as *mut NMLVCUSTOMDRAW;
                unsafe { (*cd).clrText = if theme::get().dark { ERROR_DARK } else { ERROR_LIGHT } };
                CDRF_NEWFONT as LRESULT
            } else {
                CDRF_DODEFAULT as LRESULT
            }
        }
        _ => CDRF_DODEFAULT as LRESULT,
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let loword = |v: usize| v & 0xffff;
    match msg {
        WM_COMMAND => {
            match loword(wp) {
                ID_ADD => add_menu(),
                ID_UPDATE => update_selected(),
                ID_REMOVE => remove_selected(),
                _ => {}
            }
            0
        }
        WM_NOTIFY => {
            let hdr = &*(lp as *const NMHDR);
            if hdr.idFrom != ID_LIST {
                return DefWindowProcW(hwnd, msg, wp, lp);
            }
            match hdr.code {
                NM_CUSTOMDRAW => return custom_draw(&*(lp as *const NMLVCUSTOMDRAW)),
                LVN_ITEMCHANGED => {
                    with_lists(|l| l.update_buttons());
                }
                LVN_ITEMACTIVATE => {
                    let item = &*(lp as *const NMITEMACTIVATE);
                    show_details(item.iItem);
                }
                LVN_KEYDOWN => {
                    let key = &*(lp as *const NMLVKEYDOWN);
                    if key.wVKey == VK_DELETE {
                        PostMessageW(hwnd, WM_COMMAND, ID_REMOVE, 0);
                    }
                }
                _ => {}
            }
            DefWindowProcW(hwnd, msg, wp, lp)
        }
        WM_JOB_DONE => {
            let outcome = Box::from_raw(lp as *mut Outcome);
            finished(*outcome);
            0
        }
        WM_TIMER if wp == TIMER_REFRESH => {
            if IsIconic(hwnd) == 0 {
                with_lists(|l| l.refresh());
            }
            0
        }
        WM_ACTIVATE => {
            if loword(wp) as u32 != WA_INACTIVE {
                PostMessageW(hwnd, WM_REFRESH, 0, 0);
            }
            DefWindowProcW(hwnd, msg, wp, lp)
        }
        WM_REFRESH => {
            with_lists(|l| l.refresh());
            0
        }
        WM_SIZE => {
            with_lists(|l| l.layout());
            0
        }
        WM_GETMINMAXINFO => {
            let info = &mut *(lp as *mut MINMAXINFO);
            let dpi = GetDpiForWindow(hwnd).max(96) as i32;
            info.ptMinTrackSize = POINT { x: 600 * dpi / 96, y: 240 * dpi / 96 };
            0
        }
        WM_DPICHANGED => {
            let suggested = &*(lp as *const RECT);
            with_lists(|l| l.on_dpi_changed(loword(wp) as u32, suggested));
            0
        }
        WM_ERASEBKGND => {
            let mut rc: RECT = zeroed();
            GetClientRect(hwnd, &mut rc);
            FillRect(wp as HDC, &rc, theme::get().brush);
            1
        }
        WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => {
            let hdc = wp as HDC;
            SetBkMode(hdc, TRANSPARENT as i32);
            let theme = theme::get();
            SetTextColor(hdc, theme.text);
            theme.brush as LRESULT
        }
        WM_RETHEME => {
            with_lists(|l| l.apply_theme());
            0
        }
        WM_SETTINGCHANGE if theme::is_theme_setting(wp, lp) => {
            PostMessageW(hwnd, WM_RETHEME, 0, 0);
            DefWindowProcW(hwnd, msg, wp, lp)
        }
        WM_THEMECHANGED | WM_SYSCOLORCHANGE => {
            PostMessageW(hwnd, WM_RETHEME, 0, 0);
            DefWindowProcW(hwnd, msg, wp, lp)
        }
        WM_DESTROY => {
            KillTimer(hwnd, TIMER_REFRESH);
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_have_thousands_separators() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(1000), "1,000");
        assert_eq!(thousands(1_234_567), "1,234,567");
    }

    #[test]
    fn spans_round_up_to_the_minute() {
        assert_eq!(span(1), "1m");
        assert_eq!(span(59 * 60), "59m");
        assert_eq!(span(3600), "1h 00m");
        assert_eq!(span(5 * 3600 + 3 * 60), "5h 03m");
    }

    #[test]
    fn names_from_files_are_usable() {
        assert_eq!(name_from_file(r"C:\lists\firehol_level1.netset"), "firehol_level1");
        assert_eq!(name_from_file(r"C:\lists\my list (2).txt"), "my_list__2");
        assert!(blocklist::valid_name(&name_from_file(r"C:\a\x.y.z.ipset")));
        assert_eq!(name_from_file(r"C:\lists\...txt"), "");
    }

    #[test]
    fn urls_must_be_https() {
        assert!(check_url("x", "https://example.org/list.netset").is_ok());
        assert!(check_url("x", "HTTPS://example.org/").is_ok());
        assert!(check_url("x", "http://example.org/").is_err());
        assert!(check_url("x", "https://").is_err());
        assert!(check_url("bad name", "https://example.org/").is_err());
    }
}
