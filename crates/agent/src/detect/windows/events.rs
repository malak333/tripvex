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
            let (value, more) = field[open + 1..].split_once("</Data>")?;
            rest = more;
            plain(value)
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
#[derive(Debug, Default)]
pub struct Read {
    pub events: Vec<Event>,
    /// There are more than were asked for, or than there was time for.
    pub more: bool,
    /// After this record the next look begins.
    pub last: u64,
    pub took: Duration,
}

/// What gives out the events of a log: Windows, or a test. What goes wrong has
/// Windows' number.
pub trait Log {
    /// From now on those after this record. `None`: from the newest back.
    fn seek(&mut self, after: Option<u64>) -> Result<(), u32>;
    /// The next ones as XML, at most so many. An empty list: that was all.
    fn next(&mut self, most: usize, wait: Duration) -> Result<Vec<String>, u32>;
}

/// There is no such log.
pub const NO_LOG: u32 = 15007;
/// So many are asked for at a time.
const AT_ONCE: usize = 16;
const MOST_TIME: Duration = Duration::from_secs(30);

/// The events after the record `last`, the oldest first. Without `last` there
/// are none: what was before is no news. `check`: has the log been cleared, and
/// counts from the beginning again?
///
/// All in one question. The answer to a second one would come too late each
/// time where the log is slow.
pub fn look(log: &mut impl Log, last: Option<u64>, check: bool, most: usize) -> Result<Read, u32> {
    let began = Instant::now();
    let mut read = match last {
        Some(last) => after(log, last, most)?,
        None => Read {
            last: newest(log)?,
            ..Read::default()
        },
    };
    if check && last.is_some() && read.events.is_empty() && newest(log)? < read.last {
        read = after(log, 0, most)?;
    }
    read.took = began.elapsed();
    Ok(read)
}

/// The number of the last record, or 0 if there is none. That is not the same
/// as no answer: after 0 everything is new.
fn newest(log: &mut impl Log) -> Result<u64, u32> {
    const INVALID_DATA: u32 = 13;
    log.seek(None)?;
    match log.next(1, MOST_TIME)?.first() {
        Some(xml) => event(xml).map(|e| e.record).ok_or(INVALID_DATA),
        None => Ok(0),
    }
}

fn after(log: &mut impl Log, last: u64, most: usize) -> Result<Read, u32> {
    // (Whoever starts programs with command lines as long as can be must not
    // fill the memory: the rest is read next time.)
    const MOST_TEXT: usize = 8 << 20;
    /// More than 2 MiB in one answer, or something that is no event.
    const OF_THESE: [u32; 3] = [1734, 13, 15005];
    let (began, mut size) = (Instant::now(), 0);
    let mut out = Read {
        last,
        ..Read::default()
    };
    let (mut at_once, mut over) = (AT_ONCE, 0);
    log.seek(Some(last))?;
    loop {
        if out.events.len() >= most || size >= MOST_TEXT || began.elapsed() >= MOST_TIME {
            out.more = true;
            return Ok(out);
        }
        let left = MOST_TIME.saturating_sub(began.elapsed());
        let error = match log.next(at_once, left) {
            Ok(none) if none.is_empty() => return Ok(out),
            Ok(events) => {
                for xml in events {
                    size += xml.len();
                    let Some(e) = event(&xml) else { continue };
                    out.last = out.last.max(e.record);
                    out.events.push(e);
                }
                if over > 0 {
                    crate::warn!("Windows' event log: one record or more after number {} cannot be read and was left out", out.last);
                    over = 0;
                }
                continue;
            }
            Err(error) => error,
        };
        // Fewer at a time, and then past it: the same question would fail for
        // as long as the log has these. (The numbers between belong to other
        // events.)
        if at_once > 1 {
            at_once /= 2;
        } else if OF_THESE.contains(&error) && over < 1 << 20 {
            over = (2 * over).max(1);
        } else if out.events.is_empty() {
            return Err(error);
        } else {
            out.more = true;
            return Ok(out);
        }
        if let Err(error) = log.seek(Some(out.last + over)) {
            out.more = true;
            return if out.events.is_empty() {
                Err(error)
            } else {
                Ok(out)
            };
        }
    }
}

/// Which events: those of one provider after this record. The provider is
/// named because other accounts than the system's may write to a log too,
/// under a name of their own.
fn query(provider: &str, ids: &str, after: u64) -> String {
    format!(
        "*[System[Provider[@Name='{}'] and ({}) and EventRecordID>{}]]",
        provider, ids, after
    )
}

/// Asks Windows something in a thread of its own. Whoever holds the service
/// that is to answer (it can be done) must not hold this agent too. What is
/// still to be answered: the question, where the answer will be, and when it was
/// asked.
pub struct Aside<T> {
    asked: Option<(String, Receiver<T>, Instant)>,
    given_up: u32,
}

impl<T> Default for Aside<T> {
    fn default() -> Self {
        Aside {
            asked: None,
            given_up: 0,
        }
    }
}

impl<T: Send + 'static> Aside<T> {
    /// `None`: no answer in time. While one is still due nothing else is
    /// asked. It is taken up when the same is asked again: a large log can take
    /// longer than a pass may. One that never comes is given up, three times at
    /// most: each leaves a thread behind.
    pub fn ask(
        &mut self,
        question: &str,
        wait: Duration,
        what: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        const GIVE_UP: Duration = Duration::from_secs(300);
        if let Some((asked, late, since)) = self.asked.take() {
            match late.try_recv() {
                Ok(answer) if asked == question => return Some(answer),
                Err(TryRecvError::Empty) if since.elapsed() > GIVE_UP && self.given_up < 3 => {
                    self.given_up += 1;
                }
                Err(TryRecvError::Empty) => {
                    self.asked = Some((asked, late, since));
                    return None;
                }
                _ => {}
            }
        }
        let (tx, rx) = channel();
        let asked = std::thread::Builder::new().spawn(move || {
            let _ = tx.send(what());
        });
        let answer = asked.ok().and_then(|_| rx.recv_timeout(wait).ok());
        let since = Instant::now();
        self.asked = (answer.is_none()).then(|| (question.to_string(), rx, since));
        answer
    }

    /// For how long an answer has been due.
    pub fn waits(&self) -> Duration {
        let since = self.asked.as_ref().map(|(.., since)| since.elapsed());
        since.unwrap_or_default()
    }
}

/// One of Windows' logs, and what is read of it.
pub struct Channel {
    name: &'static str,
    provider: &'static str,
    ids: &'static str,
    #[cfg(windows)]
    found: Option<Handle>,
}

#[cfg(windows)]
struct Handle(windows_sys::Win32::System::EventLog::EVT_HANDLE);

#[cfg(windows)]
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: a handle that Windows gave out, closed once.
        unsafe { windows_sys::Win32::System::EventLog::EvtClose(self.0) };
    }
}

impl Channel {
    pub fn new(name: &'static str, provider: &'static str, ids: &'static str) -> Channel {
        Channel {
            name,
            provider,
            ids,
            #[cfg(windows)]
            found: None,
        }
    }
}

#[cfg(windows)]
impl Log for Channel {
    fn seek(&mut self, after: Option<u64>) -> Result<(), u32> {
        use windows_sys::Win32::Foundation::GetLastError;
        use windows_sys::Win32::System::EventLog::{
            EvtQuery, EvtQueryChannelPath, EvtQueryForwardDirection, EvtQueryReverseDirection,
        };
        let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
        let query = wide(&query(self.provider, self.ids, after.unwrap_or(0)));
        let log = wide(self.name);
        let direction = match after {
            Some(_) => EvtQueryForwardDirection,
            None => EvtQueryReverseDirection,
        };
        self.found = None;
        // SAFETY: both texts end with a zero and live until the call returns.
        let (found, error) = unsafe {
            let flags = EvtQueryChannelPath | direction;
            let found = EvtQuery(0, log.as_ptr(), query.as_ptr(), flags);
            (found, GetLastError())
        };
        if found == 0 {
            return Err(error);
        }
        self.found = Some(Handle(found));
        Ok(())
    }

    fn next(&mut self, most: usize, wait: Duration) -> Result<Vec<String>, u32> {
        use windows_sys::Win32::Foundation::{GetLastError, ERROR_NO_MORE_ITEMS};
        use windows_sys::Win32::System::EventLog::{EvtNext, EVT_HANDLE};
        let Some(found) = &self.found else {
            return Ok(Vec::new());
        };
        let mut handles: [EVT_HANDLE; AT_ONCE] = [0; AT_ONCE];
        let ask = most.min(AT_ONCE) as u32;
        let (wait, mut n) = (wait.as_millis() as u32, 0);
        // SAFETY: room for `ask` handles, and how many there were.
        let (ok, error) = unsafe {
            let ok = EvtNext(found.0, ask, handles.as_mut_ptr(), wait, 0, &mut n);
            (ok != 0, GetLastError())
        };
        if !ok {
            return match error {
                ERROR_NO_MORE_ITEMS => Ok(Vec::new()),
                error => Err(error),
            };
        }
        let handles = handles.into_iter().take(n as usize).map(Handle);
        Ok(handles.map(|h| as_xml(h.0).unwrap_or_default()).collect())
    }
}

#[cfg(not(windows))]
impl Log for Channel {
    fn seek(&mut self, after: Option<u64>) -> Result<(), u32> {
        let _ = query(self.provider, self.ids, after.unwrap_or(0));
        Err(NO_LOG)
    }

    fn next(&mut self, _: usize, _: Duration) -> Result<Vec<String>, u32> {
        Err(NO_LOG)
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
        let odd = x.replace("<Data Name='Empty'/>", "<Data Name='</Data>'>x</Data>");
        assert!(event(&odd).is_some_and(|e| !e.get("CommandLine").is_empty()));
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

    /// A log as Windows gives it out: never more than 2 MiB at once.
    #[derive(Default)]
    struct Kept {
        /// Number and length.
        all: Vec<(u64, usize)>,
        /// What goes wrong: with everything, and with one record.
        fails: Option<u32>,
        bad: Option<(u64, u32)>,
        at: Vec<(u64, usize)>,
        asked: u32,
    }

    impl Kept {
        fn of(all: impl Iterator<Item = (u64, usize)>) -> Kept {
            Kept {
                all: all.collect(),
                ..Kept::default()
            }
        }
    }

    impl Log for Kept {
        fn seek(&mut self, after: Option<u64>) -> Result<(), u32> {
            self.at = self.all.clone();
            match after {
                Some(n) => self.at.retain(|(r, _)| *r > n),
                None => self.at.reverse(),
            }
            Ok(())
        }

        fn next(&mut self, most: usize, _: Duration) -> Result<Vec<String>, u32> {
            self.asked += 1;
            assert!(self.asked < 1000, "it never ends");
            let next = &self.at[..most.min(self.at.len())];
            let bad = self.bad.filter(|(n, _)| next.iter().any(|(r, _)| r == n));
            if let Some(error) = self.fails.or(bad.map(|(_, e)| e)) {
                return Err(error);
            }
            if next.iter().map(|(_, len)| len).sum::<usize>() > 2 << 20 {
                return Err(1734);
            }
            let text = |(n, len): (u64, usize)| {
                let line = "A".repeat(len);
                xml("P", 1, n, "2026-12-31T12:00:00Z", &[("x", &line)])
            };
            Ok(self.at.drain(..most.min(self.at.len())).map(text).collect())
        }
    }

    /// What is read of it pass by pass, from record 1 on.
    fn passes(log: &mut Kept, most: usize) -> Vec<Vec<u64>> {
        let (mut last, mut out) = (1, Vec::new());
        while let Ok(read) = look(log, Some(last), true, most) {
            out.push(read.events.iter().map(|e| e.record).collect());
            last = read.last;
            if !read.more {
                break;
            }
        }
        out
    }

    #[test]
    fn long_command_lines_do_not_stop_it() {
        // All that are asked for at once are too much, whatever their length.
        for len in [10, 66_000, 200_000, 1_500_000] {
            let mut log = Kept::of((1..100).map(|n| (n, len)));
            let read = passes(&mut log, 2000);
            assert!(read.concat().iter().copied().eq(2..100), "{}", len);
        }
        // One that cannot be read is left out, and what follows is not.
        let mut log = Kept::of([1, 2, 3, 900, 2000, 2001].map(|n| (n, 10)).into_iter());
        log.bad = Some((900, 15005));
        assert_eq!(passes(&mut log, 2000), [[2, 3, 2000, 2001]]);
        log.bad = Some((2001, 13));
        assert_eq!(passes(&mut log, 2000), [[2, 3, 900, 2000]]);
    }

    #[test]
    fn no_answer_is_no_empty_log() {
        let mut log = Kept::of((1..50).map(|n| (n, 10)));
        log.fails = Some(1722);
        for last in [None, Some(7)] {
            assert_eq!(look(&mut log, last, true, 9).unwrap_err(), 1722);
        }
        log.fails = None;
        let read = look(&mut log, None, true, 9).unwrap();
        assert_eq!((read.events.len(), read.last), (0, 49), "no news");
        assert_eq!(look(&mut log, Some(49), true, 9).unwrap().last, 49);
        // It was cleared, and counts from the beginning again.
        for (check, want) in [(false, 0), (true, 49)] {
            let read = look(&mut log, Some(70), check, 99).unwrap();
            assert_eq!(read.events.len(), want);
        }
        let mut log = Kept::default();
        assert_eq!(look(&mut log, None, true, 9).unwrap().last, 0);
        assert_eq!(look(&mut log, Some(70), true, 9).unwrap().last, 0);
    }

    #[test]
    fn who_does_not_answer_holds_nobody() {
        let mut a = Aside::default();
        let long = Duration::from_secs(10);
        assert_eq!(a.ask("a", long, || 1), Some(1));
        let (tx, rx) = channel::<()>();
        let began = Instant::now();
        let hangs = move || {
            let _ = rx.recv();
            2
        };
        assert_eq!(a.ask("b", Duration::from_millis(20), hangs), None);
        assert_eq!(a.ask("b", long, || 3), None, "one at a time");
        assert_eq!(a.ask("c", long, || 3), None);
        assert!(began.elapsed() < Duration::from_secs(5));
        drop(tx);
        // The late answer is that to the same question, and to no other.
        let later = |a: &mut Aside<u32>, question: &str| loop {
            if let Some(n) = a.ask(question, long, || 4) {
                return n;
            }
            assert!(began.elapsed() < long);
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(later(&mut a, "b"), 2);
        let slow = || {
            std::thread::sleep(Duration::from_millis(50));
            5
        };
        assert_eq!(a.ask("b", Duration::ZERO, slow), None);
        assert_eq!(later(&mut a, "c"), 4);
        // Somebody stopped the service, which answers new questions later.
        let (_keep, rx) = channel::<()>();
        let hangs = move || {
            let _ = rx.recv();
            6
        };
        assert_eq!(a.ask("b", Duration::ZERO, hangs), None);
        let ago = |secs| Instant::now().checked_sub(Duration::from_secs(secs));
        a.asked.as_mut().unwrap().2 = ago(200).unwrap();
        assert_eq!(a.ask("b", long, || 7), None);
        assert!(a.waits() >= Duration::from_secs(200));
        a.asked.as_mut().unwrap().2 = ago(400).unwrap();
        assert_eq!(a.ask("b", long, || 7), Some(7));
        assert_eq!((a.waits(), a.given_up), (Duration::ZERO, 1));
    }

    /// Under Wine there is little behind these calls: only that they return.
    #[cfg(windows)]
    #[test]
    fn windows_answers() {
        for name in ["System", "No Such Log"] {
            let mut log = Channel::new(name, "x", "EventID=1");
            for last in [None, Some(0)] {
                let read = look(&mut log, last, true, 1);
                assert!(read.is_err() || read.is_ok_and(|r| r.events.is_empty()));
            }
        }
        let _ = records_starts();
    }

    /// And that it means what it says. (Wine keeps no such log.)
    #[cfg(windows)]
    #[test]
    fn a_real_windows_is_understood() {
        use super::super::defender;
        if std::path::Path::new(r"C:\windows\system32\winecfg.exe").exists() {
            return;
        }
        // It writes down each of its own starts.
        let kernel = "Microsoft-Windows-Kernel-General";
        let mut log = Channel::new("System", kernel, "EventID=12");
        let last = look(&mut log, None, true, 1).unwrap().last;
        let read = look(&mut log, Some(last - 1), true, 9).unwrap();
        let e = &read.events[0];
        assert_eq!((e.provider.as_str(), e.id, e.record), (kernel, 12, last));
        let (at, now) = (e.time / 1000, tripvex_common::now());
        assert!(at <= now + 60 && at + 366 * 86400 > now, "{}", e.time);
        assert!(!e.get("StartTime").is_empty());
        assert_eq!((read.events.len(), read.last, read.more), (1, last, false));
        // What the rules ask for is a question it can answer.
        let security = "Microsoft-Windows-Security-Auditing";
        for (name, provider, ids) in [
            ("Security", security, "EventID=4688"),
            (defender::LOG, defender::PROVIDER, defender::IDS),
        ] {
            let read = look(&mut Channel::new(name, provider, ids), None, true, 1);
            // (Not everybody may, and not every Windows has Defender.)
            let fine = |e: &u32| [5, NO_LOG].contains(e);
            assert!(
                read.as_ref().err().is_none_or(fine),
                "{}: {:?}",
                name,
                read.err()
            );
        }
        if crate::detect::procs::elevated(std::process::id()) == Some(true) {
            assert!(
                records_starts().is_some(),
                "{}",
                std::io::Error::last_os_error()
            );
        }
    }
}
