//! HTTPS downloads through WinHTTP, which ships with Windows: TLS, the
//! certificate store and the system proxy come with it, and the service
//! needs no HTTP library of its own.
//!
//! Only `https://` is accepted, redirects are refused rather than followed,
//! cookies are off, and the body is capped.

use std::ffi::c_void;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Networking::WinHttp::*;

use crate::win::{last_error, wide};

/// The parts of an `https://` URL that WinHTTP wants.
#[derive(Debug, PartialEq, Eq)]
pub struct Url {
    pub host: String,
    pub port: u16,
    /// Path and query, starting with `/`.
    pub path: String,
}

/// Parses an `https://host[:port]/path?query` URL. Anything else, including
/// credentials in the URL, is refused.
pub fn parse_https(url: &str) -> Result<Url, String> {
    let bad = |why: &str| Err(format!("`{url}` is not a usable URL: {why}"));
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return bad("it contains spaces or control characters");
    }
    let Some(rest) = url.get(..8).filter(|s| s.eq_ignore_ascii_case("https://")).map(|_| &url[8..]) else {
        return bad("only https:// is allowed");
    };
    let rest = rest.split('#').next().unwrap_or("");
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        return bad("credentials in the URL are not supported");
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let Some((addr, after)) = v6.split_once(']') else { return bad("unclosed `[`") };
        (addr, after.strip_prefix(':'))
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    let host_ok = !host.is_empty()
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b':');
    if !host_ok {
        return bad("no valid host name");
    }
    let port = match port {
        None => 443,
        Some(p) => match p.parse::<u16>() {
            Ok(p) if p > 0 => p,
            _ => return bad("bad port"),
        },
    };
    let path = if path.starts_with('?') { format!("/{path}") } else { path.to_string() };
    Ok(Url { host: host.to_string(), port, path })
}

/// A WinHTTP handle, closed on drop.
struct Handle(*mut c_void);

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { WinHttpCloseHandle(self.0) };
        }
    }
}

fn describe(code: u32) -> String {
    match code {
        12002 => "timed out".into(),
        12007 => "the server name could not be resolved".into(),
        12029 => "could not connect".into(),
        12030 => "the connection was dropped".into(),
        12175 | 12045 | 12038 | 12037 | 12057 => format!("the secure connection failed (error {code})"),
        other => format!("error {other}"),
    }
}

/// Downloads `url` and returns the body, which must come with status 200
/// and be no larger than `max` bytes.
pub fn get(url: &str, max: usize) -> Result<Vec<u8>, String> {
    let u = parse_https(url)?;
    let fail = |what: &str| format!("{url}: {what} ({})", describe(last_error()));
    unsafe {
        let agent = wide(&format!("Phoswire/{}", env!("CARGO_PKG_VERSION")));
        let session = Handle(WinHttpOpen(agent.as_ptr(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, null(), null(), 0));
        if session.0.is_null() {
            return Err(fail("starting WinHTTP"));
        }
        // Resolve, connect, send, receive, in milliseconds.
        WinHttpSetTimeouts(session.0, 15_000, 15_000, 15_000, 30_000);
        let protocols: u32 = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
        // Not fatal: an older WinHTTP refuses TLS 1.3 here and keeps its defaults.
        WinHttpSetOption(session.0, WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols as *const u32 as *const c_void, 4);

        let host = wide(&u.host);
        let connection = Handle(WinHttpConnect(session.0, host.as_ptr(), u.port, 0));
        if connection.0.is_null() {
            return Err(fail("connecting"));
        }
        let verb = wide("GET");
        let path = wide(&u.path);
        let request = Handle(WinHttpOpenRequest(
            connection.0,
            verb.as_ptr(),
            path.as_ptr(),
            null(),
            null(),
            null(),
            WINHTTP_FLAG_SECURE,
        ));
        if request.0.is_null() {
            return Err(fail("opening the request"));
        }
        let never: u32 = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        WinHttpSetOption(request.0, WINHTTP_OPTION_REDIRECT_POLICY, &never as *const u32 as *const c_void, 4);
        let no_cookies: u32 = WINHTTP_DISABLE_COOKIES;
        WinHttpSetOption(request.0, WINHTTP_OPTION_DISABLE_FEATURE, &no_cookies as *const u32 as *const c_void, 4);

        if WinHttpSendRequest(request.0, null(), 0, null(), 0, 0, 0) == 0 {
            return Err(fail("sending the request"));
        }
        if WinHttpReceiveResponse(request.0, null_mut()) == 0 {
            return Err(fail("receiving the response"));
        }
        let mut status = 0u32;
        let mut len = 4u32;
        if WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            &mut status as *mut u32 as *mut c_void,
            &mut len,
            null_mut(),
        ) == 0
        {
            return Err(fail("reading the status"));
        }
        if status != 200 {
            let note = if (300..400).contains(&status) { " (redirects are not followed)" } else { "" };
            return Err(format!("{url}: the server answered HTTP {status}{note}"));
        }

        let mut body = Vec::new();
        loop {
            let mut available = 0u32;
            if WinHttpQueryDataAvailable(request.0, &mut available) == 0 {
                return Err(fail("reading the body"));
            }
            if available == 0 {
                return Ok(body);
            }
            let start = body.len();
            if start + available as usize > max {
                return Err(format!("{url}: larger than {} KiB; refused", max / 1024));
            }
            body.resize(start + available as usize, 0);
            let mut read = 0u32;
            if WinHttpReadData(request.0, body[start..].as_mut_ptr().cast(), available, &mut read) == 0 {
                return Err(fail("reading the body"));
            }
            body.truncate(start + read as usize);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_https_urls_are_accepted() {
        let u = parse_https("https://www.spamhaus.org/drop/drop_v4.json").unwrap();
        assert_eq!(u, Url { host: "www.spamhaus.org".into(), port: 443, path: "/drop/drop_v4.json".into() });
        assert_eq!(parse_https("HTTPS://example.com").unwrap().path, "/");
        assert_eq!(parse_https("https://example.com?x=1").unwrap().path, "/?x=1");
        assert_eq!(parse_https("https://example.com:8443/a#frag").unwrap(), Url { host: "example.com".into(), port: 8443, path: "/a".into() });
        assert_eq!(parse_https("https://[2001:db8::1]:444/x").unwrap().host, "2001:db8::1");
        for bad in [
            "http://example.com/list.txt",
            "ftp://example.com/",
            "example.com/list.txt",
            "https://",
            "https://user:pw@example.com/",
            "https://example.com:0/",
            "https://example.com:99999/",
            "https://exa mple.com/",
            "https://example.com/a\nb",
            "https://ex_ample.com/",
            "https://[::1/",
        ] {
            assert!(parse_https(bad).is_err(), "{bad}");
        }
    }

    /// Needs internet access: `cargo test --lib fetch_works -- --ignored`.
    #[test]
    #[ignore]
    fn fetch_works() {
        let body = get("https://example.com/", 1 << 20).unwrap();
        assert!(String::from_utf8_lossy(&body).contains("Example Domain"));
        assert!(get("https://example.com/", 10).unwrap_err().contains("refused"));
        assert!(get("https://example.com/no-such-page-phoswire", 1 << 20).unwrap_err().contains("HTTP 404"));
        assert!(get("https://no-such-host.invalid/", 1 << 20).is_err());
    }
}
