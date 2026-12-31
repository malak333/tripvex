//! Windows' event logs, read in this process: `wevtutil` would be one more
//! program at every pass, which Windows then writes down as well.

use crate::detect::bans::{civil, utc};
use crate::detect::logins::xml_tag;
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::time::{Duration, Instant};

/// One event, from its XML.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Event {
    pub id: u32,
    /// Its number in the log.
    pub record: u64,
    /// Milliseconds since 1970.
    pub time: u64,
    pub provider: String,
    /// The account that wrote it, as Windows fills it in (a SID).
    pub writer: String,
    data: Vec<(String, String)>,
}

impl Event {
    pub fn get(&self, name: &str) -> &str {
        let found = self.data.iter().find(|(n, _)| n == name);
        found.map_or("", |(_, v)| v.as_str())
    }
}

/// `name='value'` in the tag that `text` begins with.
fn attribute(text: &str, name: &str) -> Option<String> {
    let tag = text.split('>').next()?;
    let (_, value) = tag.split_once(&format!(" {}=", name))?;
    let quote = value.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
    Some(plain(value[1..].split(quote).next()?))
}

/// The text behind the entities of XML, on one line.
fn plain(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        // (A name, or a number: short.)
        let end = rest.bytes().take(12).position(|b| b == b';');
        let c = end.and_then(|end| match &rest[1..end] {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "amp" => Some('&'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            n => {
                let n = n.strip_prefix('#')?;
                let n = match n.strip_prefix(['x', 'X']) {
                    Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                    None => n.parse().ok()?,
                };
                char::from_u32(n)
            }
        });
        match (c, end) {
            (Some(c), Some(end)) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            _ => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    // (Names go into titles.)
    out.replace(|c: char| c.is_control(), " ")
}

/// The fields are read one after the other, and the first of each name
/// counts: a command line says what its author wants.
pub fn event(xml: &str) -> Option<Event> {
    let (system, mut rest) = xml.split_once("</System>")?;
    let tag = |name: &str| {
        let at = system.find(&format!("<{}", name))?;
        Some(&system[at..])
    };
    let mut e = Event {
        id: xml_tag(system, "EventID")?.parse().ok()?,
        record: xml_tag(system, "EventRecordID")?.parse().ok()?,
        time: time(&attribute(tag("TimeCreated")?, "SystemTime")?)?,
        provider: attribute(tag("Provider")?, "Name")?,
        writer: tag("Security")
            .and_then(|t| attribute(t, "UserID"))
            .unwrap_or_default(),
        data: Vec::new(),
    };
    while let Some(at) = rest.find("<Data").filter(|_| e.data.len() < 64) {
        let field = &rest[at..];
        let open = field.find('>')?;
        let name = attribute(field, "Name").unwrap_or_default();
        let value = if field[..open].ends_with('/') {
            rest = &field[open..];
            String::new()
        } else {
            let end = field.find("</Data>")?;
            rest = &field[end..];
            plain(&field[open + 1..end])
        };
        if e.data.iter().all(|(n, _)| *n != name) {
            e.data.push((name, value));
        }
    }
    Some(e)
}

/// "2026-12-31T12:00:00.1234567Z"
fn time(s: &str) -> Option<u64> {
    let secs = utc(civil(s, b'T')?);
    let digits = s.get(19..)?.strip_prefix('.').unwrap_or("");
    let ms = digits.bytes().chain(*b"000").take(3).fold(0, |n, d| {
        n * 10 + u64::from(if d.is_ascii_digit() { d - b'0' } else { 0 })
    });
    Some(secs * 1000 + ms)
}

/// What a look into a log brought.
#[derive(Default)]
pub struct Read {
    pub events: Vec<Event>,
    /// There are more than were asked for, or than there was time for.
    pub more: bool,
}

/// Which events: those of one provider after this record. The provider is
/// named because other accounts than the system's may write to a log too,
/// under a name of their own.
pub fn query(provider: &str, ids: &str, after: u64) -> String {
    format!(
        "*[System[Provider[@Name='{}'] and ({}) and EventRecordID>{}]]",
        provider, ids, after
    )
}

/// Asks Windows something in a thread of its own. Whoever holds the service
/// that is to answer (it can be done) must not hold this agent too.
pub struct Aside<T>(Option<Receiver<T>>);

impl<T> Default for Aside<T> {
    fn default() -> Self {
        Aside(None)
    }
}

impl<T: Send + 'static> Aside<T> {
    /// `None`: no answer in time. While one is still due nothing else is
    /// asked, so there is never more than one thread.
    pub fn ask(&mut self, wait: Duration, what: impl FnOnce() -> T + Send + 'static) -> Option<T> {
        if let Some(late) = &self.0 {
            if matches!(late.try_recv(), Err(TryRecvError::Empty)) {
                return None;
            }
        }
        let (tx, rx) = channel();
        let asked = std::thread::Builder::new().spawn(move || {
            let _ = tx.send(what());
        });
        let answer = asked.ok().and_then(|_| rx.recv_timeout(wait).ok());
        self.0 = answer.is_none().then_some(rx);
        answer
    }
}

/// Events of a log that fit a query, the oldest first; with `newest` only the
/// last one of all. `None`: the log cannot be read, or does not exist.
#[cfg(windows)]
pub fn read(log: &str, query: &str, newest: bool, most: usize, until: Instant) -> Option<Read> {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_NO_MORE_ITEMS};
    use windows_sys::Win32::System::EventLog::{
        EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryForwardDirection,
        EvtQueryReverseDirection, EVT_HANDLE,
    };
    struct Handle(EVT_HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: a handle that Windows gave out, closed once.
            unsafe { EvtClose(self.0) };
        }
    }
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (log, query) = (wide(log), wide(query));
    let direction = match newest {
        true => EvtQueryReverseDirection,
        false => EvtQueryForwardDirection,
    };
    // SAFETY: both texts end with a zero and live until the call returns.
    let found = unsafe {
        let flags = EvtQueryChannelPath | direction;
        EvtQuery(0, log.as_ptr(), query.as_ptr(), flags)
    };
    if found == 0 {
        return None;
    }
    let found = Handle(found);
    let mut out = Read::default();
    loop {
        let mut handles: [EVT_HANDLE; 32] = [0; 32];
        let ask = if newest { 1 } else { handles.len() as u32 };
        let mut n = 0;
        // SAFETY: room for `ask` handles, and how many there were.
        let (ok, error) = unsafe {
            let ok = EvtNext(found.0, ask, handles.as_mut_ptr(), 1000, 0, &mut n);
            (ok != 0, GetLastError())
        };
        if !ok {
            out.more = error != ERROR_NO_MORE_ITEMS;
            return Some(out);
        }
        // (All are closed, also those that are not read.)
        let handles = handles.into_iter().take(n as usize);
        for h in handles.map(Handle).collect::<Vec<_>>() {
            if out.events.len() >= most || Instant::now() >= until {
                out.more = true;
                return Some(out);
            }
            out.events.extend(as_xml(h.0).and_then(|x| event(&x)));
        }
        if newest || n == 0 {
            return Some(out);
        }
    }
}

#[cfg(windows)]
fn as_xml(event: windows_sys::Win32::System::EventLog::EVT_HANDLE) -> Option<String> {
    use windows_sys::Win32::System::EventLog::{EvtRender, EvtRenderEventXml};
    // A command line has 32,767 characters at most, each up to 6 in XML.
    const MOST: usize = 1 << 20;
    let mut buf = vec![0u16; 8 << 10];
    loop {
        let (mut bytes, mut properties) = (0, 0);
        // SAFETY: the size given is that of the buffer, in bytes.
        let ok = unsafe {
            EvtRender(
                0,
                event,
                EvtRenderEventXml,
                std::mem::size_of_val(&buf[..]) as u32,
                buf.as_mut_ptr().cast(),
                &mut bytes,
                &mut properties,
            )
        };
        let needs = bytes as usize / 2;
        if ok != 0 {
            let text = buf.get(..needs)?;
            return Some(String::from_utf16_lossy(text).trim_end_matches('\0').into());
        }
        if needs <= buf.len() || needs > MOST {
            return None;
        }
        buf = vec![0; needs];
    }
}

/// Does Windows write down which programs start? `None`: it did not say.
#[cfg(windows)]
pub fn records_starts() -> Option<bool> {
    use windows_sys::Win32::Security::Authentication::Identity::{
        AuditFree, AuditQuerySystemPolicy, Audit_DetailedTracking_ProcessCreation,
        POLICY_AUDIT_EVENT_SUCCESS,
    };
    let mut policy = std::ptr::null_mut();
    // SAFETY: one GUID, as it says; the answer is read only if there is one,
    // and given back once.
    unsafe {
        let ok = AuditQuerySystemPolicy(&Audit_DetailedTracking_ProcessCreation, 1, &mut policy);
        if !ok || policy.is_null() {
            return None;
        }
        let set = (*policy).AuditingInformation;
        AuditFree(policy.cast());
        Some(set & POLICY_AUDIT_EVENT_SUCCESS as u32 != 0)
    }
}

#[cfg(not(windows))]
pub fn read(_: &str, _: &str, _: bool, _: usize, _: Instant) -> Option<Read> {
    None
}

#[cfg(not(windows))]
pub fn records_starts() -> Option<bool> {
    None
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// An event as Windows prints it. `data`: name and value, as in the XML.
    pub fn xml(provider: &str, id: u32, record: u64, time: &str, data: &[(&str, &str)]) -> String {
        let data: String = data
            .iter()
            .map(|(n, v)| match *v {
                "" => format!("<Data Name='{}'/>", n),
                v => format!("<Data Name='{}'>{}</Data>", n, v),
            })
            .collect();
        format!("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='{provider}' Guid='{{54849625-5478-4994-a5ba-3e3b0328c30d}}'/><EventID>{id}</EventID><Version>2</Version><TimeCreated SystemTime='{time}'/><EventRecordID>{record}</EventRecordID><Channel>Security</Channel><Computer>web.example.com</Computer><Security UserID='S-1-5-18'/></System><EventData>{data}</EventData></Event>")
    }

    #[test]
    fn events_are_read_field_by_field() {
        let x = xml(
            "P",
            4688,
            7,
            "2026-12-31T12:00:00.1234567Z",
            &[
                ("Empty", ""),
                (
                    "CommandLine",
                    "a &lt;b&gt; &amp;amp; &quot;c&apos; &#65;&#x42; &x; &#xD800; 5&6\r\n\td",
                ),
                ("CommandLine", "another"),
            ],
        );
        let e = event(&x).unwrap();
        assert_eq!((e.id, e.record, e.provider.as_str()), (4688, 7, "P"));
        assert_eq!(e.time, 1_798_718_400_123);
        assert_eq!(e.writer, "S-1-5-18");
        assert_eq!((e.get("Empty"), e.get("Missing")), ("", ""));
        assert_eq!(
            e.get("CommandLine"),
            "a <b> &amp; \"c' AB &x; &#xD800; 5&6   d"
        );
        assert_eq!(event(&x.replace('\'', "\"")).unwrap(), e, "both quotes");
        // (Older systems.)
        let q = x.replace("<EventID>", "<EventID Qualifiers='0'>");
        assert_eq!(event(&q).unwrap(), e);
        for at in 0..x.len() {
            if let Some(cut) = x.get(..at) {
                event(cut);
            }
        }
        assert_eq!(event("<Event><System><EventID>1</EventID>"), None);
        for (s, ms) in [("Z", 0), (".5Z", 500), ("", 0), (".12345", 123)] {
            assert_eq!(time(&format!("1970-01-01T00:00:01{}", s)), Some(1000 + ms));
        }
        assert_eq!(time("yesterday"), None);
    }

    #[test]
    fn a_command_line_does_not_choose_the_other_fields() {
        let forged = "x &lt;/Data&gt;&lt;Data Name='Parent'&gt;explorer.exe &lt;/System&gt;";
        let x = xml(
            "P",
            1,
            1,
            "2026-12-31T12:00:00Z",
            &[("CommandLine", forged), ("Parent", "w3wp.exe")],
        );
        let e = event(&x).unwrap();
        assert_eq!(e.get("Parent"), "w3wp.exe");
        assert!(e.get("CommandLine").contains("<Data Name='Parent'>"));
    }

    #[test]
    fn who_does_not_answer_holds_nobody() {
        let mut a = Aside::default();
        assert_eq!(a.ask(Duration::from_secs(10), || 1), Some(1));
        let (tx, rx) = channel::<()>();
        let began = Instant::now();
        let hangs = move || {
            let _ = rx.recv();
            2
        };
        assert_eq!(a.ask(Duration::from_millis(20), hangs), None);
        assert_eq!(a.ask(Duration::from_secs(10), || 3), None, "one at a time");
        assert!(began.elapsed() < Duration::from_secs(5));
        drop(tx);
        // (The late answer is about another question.)
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Some(n) = a.ask(Duration::from_secs(10), || 4) {
                assert_eq!(n, 4);
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("never asked again");
    }

    /// Under Wine there is little behind these calls: only that they return.
    #[cfg(windows)]
    #[test]
    fn windows_answers() {
        let until = Instant::now() + Duration::from_secs(20);
        if let Some(r) = read("System", "*", true, 1, until) {
            assert!(r.events.len() <= 1);
        }
        assert!(read("No Such Log", "*", true, 1, until).is_none_or(|r| r.events.is_empty()));
        let _ = records_starts();
    }
}
