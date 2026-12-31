//! Does a script take orders from whoever calls it?
//!
//! That is what makes a script a web shell: something out of the request ends
//! up where code or a command is run. Many ordinary scripts have both in one
//! file, a page with `$_GET` and a call of `exec`, so what matters is whether
//! the one gets to the other. PHP is read as PHP for that: words in comments
//! and texts don't count, and variables are followed from one to the next.

use crate::detect::mask;
use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet};

/// So much of a script is read, from its start and from its end.
pub const HEAD: usize = 64 << 10;
pub const TAIL: usize = 4 << 10;
/// Steps for one script. What needs more was written to keep somebody busy.
const WORK: usize = 500_000;
/// Something out of the request this close to where a variable is run counts,
/// even if the way from one to the other was not found.
const NEAR: usize = 300;
/// Longer texts in the line that is shown can be passwords and keys.
const LONG: usize = 12;
const SHOWN: usize = 200;

/// The start and the end of a file.
#[derive(Clone, Debug, Default)]
pub struct Bytes {
    pub head: Vec<u8>,
    /// Empty for a file that `head` holds whole.
    pub tail: Vec<u8>,
    /// Nothing is left out between the two.
    pub whole: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Kind {
    /// Nothing a web server would run.
    #[default]
    Other,
    /// A script that does nothing: `<?php // Silence is golden.`
    Idle,
    Script,
    /// It runs what a visitor sends it, or makes the web server run files
    /// that are no scripts.
    Orders,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Content {
    pub kind: Kind,
    /// The lines that take the orders, up to `LINES` of them.
    pub orders: Vec<Order>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Order {
    /// Without long texts.
    pub line: String,
    /// Tells this line from another one in the same file.
    pub mark: String,
}

const LINES: usize = 8;

impl Content {
    fn add(&mut self, line: String, raw: &[u8]) {
        use sha2::Digest;
        self.kind = Kind::Orders;
        let d = sha2::Sha256::digest(raw.trim_ascii());
        let mark: String = d.iter().take(6).map(|b| format!("{:02x}", b)).collect();
        if self.orders.len() < LINES && !self.orders.iter().any(|o| o.mark == mark) {
            self.orders.push(Order { line, mark });
        }
    }
}

/// What a web server takes a file for, going by its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    /// `.htaccess` and the like: says what is run, and how.
    Settings,
    Php,
    /// JSP, ASP and the like.
    Page,
    /// Programs, which only run in places set up for them.
    Cgi,
}

pub fn by_name(name: &str) -> Option<Lang> {
    let name = name.to_ascii_lowercase();
    if matches!(name.as_str(), ".htaccess" | ".user.ini" | "web.config") {
        return Some(Lang::Settings);
    }
    // (shell.php.jpg: Apache can be set up to run that as PHP.)
    for e in name.split('.').skip(1) {
        match e {
            "phtml" | "phar" | "pht" | "phps" => return Some(Lang::Php),
            "jsp" | "jspx" | "jspf" | "jsw" | "asp" | "aspx" | "ashx" | "asmx" | "cfm" => {
                return Some(Lang::Page)
            }
            _ => {}
        }
        if let Some(v) = e.strip_prefix("php") {
            if v.len() <= 2 && v.bytes().all(|b| b.is_ascii_digit()) {
                return Some(Lang::Php);
            }
        }
    }
    let (_, end) = name.rsplit_once('.')?;
    matches!(
        end,
        "cgi" | "fcgi" | "pl" | "py" | "rb" | "lua" | "sh" | "shtml" | "war"
    )
    .then_some(Lang::Cgi)
}

pub fn judge(name: &str, b: &Bytes) -> Content {
    let lang = by_name(name);
    let mut out = Content::default();
    if lang == Some(Lang::Settings) {
        out.kind = Kind::Script;
        for h in [&b.head, &b.tail] {
            settings(name, h, &mut out);
        }
        return out;
    }
    let (mut tags, mut idle) = (false, true);
    for (i, h) in [&b.head, &b.tail].into_iter().enumerate() {
        // In a second look short tags count (`<? system(...`), and the end of
        // a long script starts in the middle of it.
        for start in [Start::Tags, Start::ShortTags, Start::Inside] {
            let wanted = match start {
                Start::Tags => true,
                Start::ShortTags => short_tags(h),
                Start::Inside => i == 1 && (tags || lang == Some(Lang::Php)),
            };
            if !wanted || h.is_empty() {
                continue;
            }
            let mut php = Php::read(h, start);
            for (from, to) in php.orders() {
                let (a, z) = line_of(h, from);
                out.add(php.shown(from), &h[a..z.max(to)]);
            }
            if start != Start::Inside {
                tags |= php.tags;
                idle &= php.idle();
            }
        }
        let cgi = (!tags).then(|| cgi_orders(h, lang)).flatten();
        for at in [page_orders(h), cgi].into_iter().flatten() {
            let (a, z) = line_of(h, at);
            out.add(plain_line(h, at), &h[a..z]);
        }
    }
    if out.kind == Kind::Orders {
        return out;
    }
    let h = &b.head;
    let program = h.starts_with(b"#!") && textual(&h[2..]) && h[2..].contains(&b'/');
    let page = find(h, b"<%@").is_some_and(|at| textual(&h[at + 3..]));
    let includes = find(h, b"<!--#exec").is_some() || find(h, b"<!--#include").is_some();
    let server_side = name.to_ascii_lowercase().ends_with(".shtml");
    out.kind = match lang {
        // (Data that somebody has given the name of a script.)
        Some(Lang::Php) if idle && (tags || b.whole) && !program => Kind::Idle,
        Some(Lang::Cgi) if server_side && !includes && b.whole => Kind::Idle,
        Some(_) => Kind::Script,
        // Packed files have scripts in them that nobody runs there.
        None if packed(h) => Kind::Other,
        None if tags && idle => Kind::Idle,
        None if tags || program || page => Kind::Script,
        None => Kind::Other,
    };
    out
}

fn packed(h: &[u8]) -> bool {
    [
        &b"PK\x03\x04"[..],
        b"\x1f\x8b",
        b"BZh",
        b"\xfd7zXZ",
        b"7z\xbc\xaf",
        b"Rar!",
        b"\x28\xb5\x2f\xfd",
    ]
    .iter()
    .any(|m| h.starts_with(m))
        || h.get(257..262) == Some(b"ustar")
}

// ------------------------------------------------------------ plain searches

fn word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

/// The first place of `w`, in any case.
fn find(h: &[u8], w: &[u8]) -> Option<usize> {
    let first = w[0];
    let mut from = 0;
    while let Some(i) = h[from..]
        .iter()
        .position(|b| b.eq_ignore_ascii_case(&first))
    {
        let at = from + i;
        if h.len() < at + w.len() {
            return None;
        }
        if h[at..at + w.len()].eq_ignore_ascii_case(w) {
            return Some(at);
        }
        from = at + 1;
    }
    None
}

fn all<'a>(h: &'a [u8], w: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    let mut from = 0;
    std::iter::from_fn(move || {
        let at = from + find(&h[from..], w)?;
        from = at + 1;
        Some(at)
    })
}

/// Does this go on like something a person wrote? (Three bytes that look like
/// a tag turn up in every hundredth picture.)
fn textual(h: &[u8]) -> bool {
    let h = &h[..h.len().min(12)];
    h.len() >= 3
        && h.iter()
            .all(|b| matches!(b, b' '..=b'~' | b'\t' | b'\r' | b'\n'))
}

fn short_tags(h: &[u8]) -> bool {
    all(h, b"<?").any(|at| {
        let next = &h[at + 2..];
        textual(next) && !next[0].eq_ignore_ascii_case(&b'x') && find(&next[..3], b"php").is_none()
    })
}

/// Where the line around `at` starts and ends.
fn line_of(h: &[u8], at: usize) -> (usize, usize) {
    let from = at.saturating_sub(2000);
    let a = h[from..at]
        .iter()
        .rposition(|b| *b == b'\n')
        .map_or(from, |i| from + i + 1);
    let to = h.len().min(at + 2000);
    let z = h[at..to]
        .iter()
        .position(|b| *b == b'\n')
        .map_or(to, |i| at + i);
    (a, z)
}

/// The line around `at`, with long texts in quotes left out.
fn plain_line(h: &[u8], at: usize) -> String {
    let (a, z) = line_of(h, at);
    let mut parts: Vec<(usize, String)> = Vec::new();
    let mut i = a;
    while i < z {
        let b = h[i];
        if matches!(b, b'"' | b'\'') {
            let end = h[i + 1..z].iter().position(|c| *c == b);
            let len = end.unwrap_or(z - i - 1);
            let text = String::from_utf8_lossy(&h[i + 1..i + 1 + len]);
            let text = if len > LONG { "***".into() } else { text };
            parts.push((i, format!("{0}{1}{0}", b as char, text)));
            i += len + 2;
        } else {
            let len = h[i..z]
                .iter()
                .position(|c| matches!(c, b'"' | b'\''))
                .unwrap_or(z - i);
            // (`cut` has to find the place, whatever stands in front of it.)
            let len = if i < at && at < i + len { at - i } else { len };
            parts.push((i, String::from_utf8_lossy(&h[i..i + len]).into_owned()));
            i += len;
        }
    }
    cut(&parts, at)
}

/// What a visitor sent, as scripts write it.
const SENT: &[&str] = &[
    "$_",
    "QUERY_STRING",
    "REQUEST_URI",
    "PATH_INFO",
    "HTTP_",
    "param(",
    "getParameter",
    "FieldStorage",
];

/// Put a line together, at most `SHOWN` characters around what counts, and
/// without secrets.
fn cut(parts: &[(usize, String)], at: usize) -> String {
    let (mut out, mut here) = (String::new(), 0);
    for (from, s) in parts {
        if *from <= at {
            here = out.chars().count() + (at - from).min(s.chars().count());
        }
        out.push_str(s);
    }
    let printable = |c: char| if c.is_control() { ' ' } else { c };
    // (`mask` looks at no more of it.)
    let out: String = out.chars().map(printable).take(4000).collect();
    let here = out.char_indices().nth(here).map_or(out.len(), |(i, _)| i);
    // The two sides on their own: what counts must not pass for the value of
    // the name in front of it (`$pass=system($_GET["c"])`). Not in the middle
    // of quotes: that turns those behind it around.
    let mut quoted = mask::quotes(&out).into_iter();
    let quoted = quoted.find(|(a, b)| *a < here && here <= *b);
    let from = quoted.map_or(here, |(a, _)| a);
    let mut hide = mask::hidden(&out[..from]);
    let behind = mask::hidden(&out[from..]).into_iter();
    hide.extend(behind.map(|((a, b), n)| ((a + from, b + from), n)));
    // And the whole line, except for what counts: a password behind it can
    // belong to a command in front, `mysql -e "$(...)" -p...`.
    let call = out[here..].chars().take_while(|c| !c.is_whitespace());
    let end = here + call.take(12).map(char::len_utf8).sum::<usize>();
    let counts =
        |(a, b): mask::Range| a < end && here < b || SENT.iter().any(|s| out[a..b].contains(s));
    let whole = mask::hidden(&out).into_iter();
    hide.extend(whole.filter(|(of, _)| !counts(*of)));
    let long = |s: &str| s.chars().count();
    let ahead = hide.iter().filter(|((_, b), _)| *b <= here).copied();
    let place = long(&mask::without(&out[..here], ahead.collect()));
    let line = mask::without(&out, hide);
    let skip = if long(&line) <= SHOWN {
        0
    } else {
        place.saturating_sub(60)
    };
    let s: String = line.chars().skip(skip).take(SHOWN).collect();
    s.trim().to_string()
}

/// `needles`, not as a part of a longer word.
fn words<'a>(h: &'a [u8], needles: &'a [&'a [u8]]) -> impl Iterator<Item = usize> + 'a {
    needles.iter().flat_map(move |w| {
        all(h, w).filter(move |at| {
            let before = at.checked_sub(1).map(|i| h[i]);
            let after = h.get(at + w.len()).copied();
            !before.is_some_and(|b| word(b) && word(w[0]))
                && !after.is_some_and(|b| word(b) && word(w[w.len() - 1]))
        })
    })
}

/// A JSP or ASP page that runs what it is sent.
fn page_orders(h: &[u8]) -> Option<usize> {
    const FROM: &[&[u8]] = &[
        b"request.getParameter",
        b"request.getHeader",
        b"request.getInputStream",
        b"request.getReader",
        b"request.getQueryString",
        b"Request[",
        b"Request(",
        b"Request.Form",
        b"Request.Item",
        b"Request.QueryString",
        b"Request.Headers",
        b"Request.Cookies",
        b"Request.BinaryRead",
    ];
    find(h, b"<%").or_else(|| find(h, b"<jsp:"))?;
    words(h, FROM).next()?;
    let runs = words(
        h,
        &[
            b"getRuntime",
            b"ProcessBuilder",
            b"defineClass",
            b"Process.Start",
            b"ProcessStartInfo",
            b"WScript.Shell",
        ],
    )
    .next();
    runs.or_else(|| {
        let from: Vec<usize> = words(h, FROM).collect();
        words(h, &[b"eval", b"execute", b"executeglobal"])
            .find(|at| from.iter().any(|f| f > at && f - at < 60))
    })
}

/// A program for the web server that runs what it is sent.
fn cgi_orders(h: &[u8], lang: Option<Lang>) -> Option<usize> {
    if lang != Some(Lang::Cgi) && !h.starts_with(b"#!") {
        return None;
    }
    const FROM: &[&[u8]] = &[
        b"QUERY_STRING",
        b"REQUEST_URI",
        b"PATH_INFO",
        b"HTTP_USER_AGENT",
        b"HTTP_COOKIE",
        b"HTTP_REFERER",
        b"HTTP_ACCEPT",
        b"HTTP_X_",
        b"CONTENT_LENGTH",
        b"FieldStorage",
        b"param(",
    ];
    const RUNS: &[&[u8]] = &[
        b"eval",
        b"exec",
        b"system",
        b"popen",
        b"Popen",
        b"subprocess",
        b"check_output",
        b"sh -c",
        b"qx",
        b"spawn",
        b"`",
        b"open3",
    ];
    // A shell script with what was asked for as its command.
    let command = all(h, b"QUERY_STRING").find(|at| {
        let (a, _) = line_of(h, *at);
        if !h[*at..].starts_with(b"QUERY_STRING") || h.get(at + 12) == Some(&b'=') {
            return false;
        }
        let before: Vec<u8> = h[a..*at].to_vec();
        let before = String::from_utf8_lossy(&before);
        let before = before.rsplit([';', '|', '&']).next().unwrap_or_default();
        matches!(before.trim_start(), "$" | "${" | "$(" | "$($" | "$(${")
    });
    command.or_else(|| {
        let from: Vec<usize> = words(h, FROM).collect();
        words(h, RUNS).find(|at| {
            // (In Perl, `eval { ... }` catches errors.)
            let next = h[*at..].iter().skip_while(|b| word(**b));
            let next = next.copied().find(|b| !b.is_ascii_whitespace());
            next != Some(b'{') && from.iter().any(|f| f.abs_diff(*at) <= NEAR)
        })
    })
}

// ----------------------------------------------------------------- settings

/// Settings that make the web server run what is no script by its name.
fn settings(name: &str, h: &[u8], out: &mut Content) {
    let text = String::from_utf8_lossy(h);
    let mut found = |l: &str| out.add(plain_line(l.as_bytes(), 0), l.as_bytes());
    if name.eq_ignore_ascii_case("web.config") {
        let runs = |l: &&str| find(l.as_bytes(), b"scriptProcessor").is_some();
        text.lines().filter(runs).for_each(&mut found);
        return;
    }
    // (A line can go on in the next one.)
    let text = text.replace("\\\r\n", " ").replace("\\\n", " ");
    // Many keep scripts from running in a folder by making them programs, and
    // forbidding those.
    let options = |what: &str| {
        text.lines().any(|l| {
            let mut w = l.split_whitespace();
            w.next().is_some_and(|k| k.eq_ignore_ascii_case("options"))
                && w.any(|o| o.eq_ignore_ascii_case(what))
        })
    };
    let allows = ["+ExecCGI", "ExecCGI", "+All", "All"];
    let no_programs = options("-ExecCGI") && !allows.iter().any(|o| options(o));
    // What a <Files> section is about.
    let mut about: Option<bool> = None;
    for l in text.lines() {
        let l = l.trim();
        let low = l.to_ascii_lowercase();
        let mut w = low.split([' ', '\t', '=']).filter(|w| !w.is_empty());
        let key = w.next().unwrap_or_default();
        let rest: Vec<&str> = w.map(|w| w.trim_matches(['"', '\''])).collect();
        if key.starts_with("<files") {
            about = Some(only_scripts(low.trim_start_matches(key)));
        } else if key.starts_with("</files") {
            about = None;
        }
        let first = rest.first().copied().unwrap_or_default();
        let second = rest.get(1).copied().unwrap_or_default();
        let on = |v: &str| matches!(v, "on" | "1" | "true" | "yes");
        let target = |v: &str| !v.is_empty() && v != "none";
        let runs = [
            "php",
            "cgi",
            "server-parsed",
            "proxy:",
            "python",
            "perl",
            "lua",
            "mod_",
            "ruby",
        ]
        .iter()
        .any(|k| first.contains(k));
        // `AddHandler application/x-httpd-php81 .php .phtml` picks a version.
        let others = rest.iter().skip(1).any(|e| {
            let e = e.trim_start_matches('.');
            !e.starts_with('#') && !e.starts_with("ph") && !e.is_empty()
        });
        let hit = match key {
            "auto_prepend_file" | "auto_append_file" => target(first),
            "php_value" | "php_admin_value" => {
                matches!(first, "auto_prepend_file" | "auto_append_file") && target(second)
            }
            "php_flag" | "php_admin_flag" => first == "engine" && on(second),
            "addhandler" | "addtype" if first == "cgi-script" && no_programs => false,
            "addhandler" | "addtype" => runs && others,
            "sethandler" | "forcetype" => runs && about != Some(true),
            "action" => second.starts_with('/'),
            "addoutputfilter" | "setoutputfilter" => first.split(';').any(|f| f == "includes"),
            "options" => rest
                .iter()
                .any(|o| matches!(o.trim_start_matches('+'), "execcgi")),
            _ => false,
        };
        if hit {
            found(l);
        }
    }
}

/// Is a `<Files>` section only about files that are scripts anyway?
fn only_scripts(pattern: &str) -> bool {
    let mut words = pattern
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .peekable();
    words.peek().is_some()
        && words.all(|w| {
            w.starts_with("ph")
                || matches!(w, "index" | "s" | "t" | "p" | "i")
                || w.bytes().all(|b| b.is_ascii_digit())
        })
}

// ---------------------------------------------------------------------- PHP

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Start {
    /// Code is what stands between `<?php` and `?>`.
    Tags,
    /// ...or after `<?`, which many servers accept as well.
    ShortTags,
    /// In the middle of the code.
    Inside,
}

/// A piece of code, from `a` to `b`.
#[derive(Clone, Copy, Debug)]
struct Token {
    k: K,
    a: u32,
    b: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum K {
    /// `$name`, without the `$`.
    Var,
    /// A name or a word of the language.
    Id,
    /// A text or a part of one, without its quotes. (`true`: with `\x41` in
    /// it for `A`.)
    Str(bool),
    Num,
    /// The start and the end of a text that has variables in it, or of a
    /// command in back quotes.
    Open(u8),
    Close,
    Op(u8),
    Arrow,
    Colons,
    To,
    Compare,
    Logic,
    Or,
    Assign,
    End,
}

struct Lexer<'a> {
    h: &'a [u8],
    out: Vec<Token>,
    tags: bool,
}

impl Lexer<'_> {
    fn put(&mut self, k: K, a: usize, b: usize) {
        let most = self.h.len();
        self.out.push(Token {
            k,
            a: a.min(most) as u32,
            b: b.min(most) as u32,
        });
    }

    fn at(&self, i: usize) -> u8 {
        self.h.get(i).copied().unwrap_or(0)
    }

    fn run(&mut self, start: Start) {
        let mut i = 0;
        if start == Start::Inside {
            i = self.code(line_of(self.h, 0).1, false, 0);
        }
        while let Some(at) = self.h[i.min(self.h.len())..]
            .iter()
            .position(|b| *b == b'<')
        {
            let at = i + at;
            let next = &self.h[at + 1..];
            let long = next.len() >= 4
                && next[..4].eq_ignore_ascii_case(b"?php")
                && next.get(4).is_none_or(u8::is_ascii_whitespace);
            let script = next.len() > 7
                && next[..7].eq_ignore_ascii_case(b"script ")
                && find(&next[..next.len().min(60)], b"php").is_some()
                && find(&next[..next.len().min(60)], b"language").is_some();
            i = if long {
                self.tags = true;
                self.code(at + 5, false, 0)
            } else if script {
                self.tags = true;
                let end = next.iter().position(|b| *b == b'>').unwrap_or(0);
                self.code(at + 2 + end, false, 0)
            } else if next.starts_with(b"?=") && textual(&next[2..]) {
                self.tags = true;
                self.put(K::Id, at, at);
                self.code(at + 3, false, 0)
            } else if start == Start::ShortTags
                && next.first() == Some(&b'?')
                && textual(&next[1..])
                && !next[1].eq_ignore_ascii_case(&b'x')
            {
                self.tags |= next[1].is_ascii_whitespace();
                self.code(at + 2, false, 0)
            } else {
                at + 1
            };
        }
    }

    /// Code, up to `?>` or to the `}` that ends a piece of code in a text.
    fn code(&mut self, mut i: usize, in_text: bool, depth: usize) -> usize {
        let mut braces = 0;
        while i < self.h.len() {
            let (b, n, m) = (self.at(i), self.at(i + 1), self.at(i + 2));
            match b {
                b'?' if n == b'>' => {
                    self.put(K::End, i, i + 2);
                    return i + 2;
                }
                b'/' if n == b'*' => {
                    let end = self.h[i + 2..].windows(2).position(|w| w == b"*/");
                    i = end.map_or(self.h.len(), |e| i + 2 + e + 2);
                }
                // An attribute: what follows it on the line is code again.
                b'#' if n == b'[' => {
                    let rest = &self.h[i..line_of(self.h, i).1];
                    i += rest
                        .iter()
                        .position(|b| *b == b']')
                        .map_or(rest.len(), |e| e + 1);
                }
                b'#' | b'/' if b == b'#' || n == b'/' => {
                    let rest = &self.h[i..];
                    let line = rest.iter().position(|b| matches!(b, b'\n' | b'\r'));
                    let rest = &rest[..line.unwrap_or(rest.len())];
                    let tag = rest.windows(2).position(|w| w == b"?>");
                    i += tag.unwrap_or(rest.len()).max(1);
                }
                b'\'' => {
                    let end = self.quoted(i + 1, b'\'');
                    self.put(K::Str(false), i + 1, end);
                    i = end + 1;
                }
                b'"' | b'`' => i = self.text(i + 1, &[b], b, depth) + 1,
                b'<' if n == b'<' && m == b'<' => i = self.heredoc(i, depth),
                b'$' if word(n) && !n.is_ascii_digit() => {
                    let end = self.name(i + 1);
                    self.put(K::Var, i + 1, end);
                    i = end;
                }
                b'0'..=b'9' => {
                    let end = i + self.h[i..]
                        .iter()
                        .position(|b| !word(*b))
                        .unwrap_or(self.h.len() - i);
                    self.put(K::Num, i, end);
                    i = end;
                }
                _ if word(b) || b == b'\\' => {
                    let end = i + self.h[i..]
                        .iter()
                        .position(|b| !word(*b) && *b != b'\\')
                        .unwrap_or(self.h.len() - i);
                    let from = if b == b'\\' { i + 1 } else { i };
                    self.put(K::Id, from, end);
                    i = end;
                }
                _ if b.is_ascii_whitespace() => i += 1,
                _ => {
                    let (k, len) = match (b, n, m) {
                        (b'-', b'>', _) => (K::Arrow, 2),
                        (b'?', b'-', b'>') => (K::Arrow, 3),
                        (b':', b':', _) => (K::Colons, 2),
                        (b'=', b'>', _) => (K::To, 2),
                        (b'=', b'=', b'=') | (b'!', b'=', b'=') | (b'<', b'=', b'>') => {
                            (K::Compare, 3)
                        }
                        (b'=' | b'!' | b'<' | b'>', b'=', _) => (K::Compare, 2),
                        (b'&', b'&', _) | (b'|', b'|', _) => (K::Logic, 2),
                        (b'?', b'?', b'=') => (K::Assign, 3),
                        (b'?', b'?', _) => (K::Or, 2),
                        (b'.' | b'+' | b'-' | b'*' | b'/' | b'%' | b'^' | b'|' | b'&', b'=', _) => {
                            (K::Assign, 2)
                        }
                        (b'=', _, _) => (K::Assign, 1),
                        _ => (K::Op(b), 1),
                    };
                    if in_text && k == K::Op(b'{') {
                        braces += 1;
                    }
                    if in_text && k == K::Op(b'}') {
                        if braces == 0 {
                            return i;
                        }
                        braces -= 1;
                    }
                    self.put(k, i, i + len);
                    i += len;
                }
            }
        }
        i
    }

    fn name(&self, from: usize) -> usize {
        let rest = self.h.get(from..).unwrap_or_default();
        from + rest.iter().position(|b| !word(*b)).unwrap_or(rest.len())
    }

    fn quoted(&self, mut i: usize, q: u8) -> usize {
        while i < self.h.len() && self.h[i] != q {
            i += if self.h[i] == b'\\' { 2 } else { 1 };
        }
        i.min(self.h.len())
    }

    /// A text with variables in it, up to `end`.
    fn text(&mut self, from: usize, end: &[u8], quote: u8, depth: usize) -> usize {
        let first = self.out.len();
        self.put(K::Open(quote), from, from);
        let (mut i, mut piece) = (from, from);
        let mut code = false;
        while i < self.h.len() && !self.h[i..].starts_with(end) {
            let (b, n) = (self.h[i], self.at(i + 1));
            if b == b'\\' && (quote != b'\n' || n == b'$') {
                i += 2;
                continue;
            }
            let var = b == b'$' && (word(n) && !n.is_ascii_digit() || n == b'{');
            if !(var || b == b'{' && n == b'$') {
                i += 1;
                continue;
            }
            code = true;
            if i > piece {
                self.put(K::Str(true), piece, i);
            }
            if b == b'{' || n == b'{' {
                if depth > 4 {
                    return self.h.len();
                }
                let from = if b == b'{' { i + 1 } else { i + 2 };
                if n == b'{' {
                    // ("${name}")
                    let to = self.name(from);
                    if self.at(to) == b'}' {
                        self.put(K::Var, from, to);
                        (i, piece) = (to + 1, to + 1);
                        continue;
                    }
                    self.put(K::Op(b'$'), i, i + 1);
                    self.put(K::Op(b'{'), i + 1, i + 2);
                }
                i = self.code(from, true, depth + 1);
                if n == b'{' {
                    self.put(K::Op(b'}'), i, i + 1);
                }
                i += 1;
            } else {
                let to = self.name(i + 1);
                self.put(K::Var, i + 1, to);
                i = to;
                if self.at(i) == b'[' {
                    let rest = &self.h[i..];
                    if let Some(e) = rest.iter().take(200).position(|b| *b == b']') {
                        self.put(K::Op(b'['), i, i + 1);
                        let inner = i + 1..i + e;
                        if self.at(i + 1) == b'$' {
                            self.put(K::Var, i + 2, inner.end);
                        } else {
                            self.put(K::Str(false), inner.start, inner.end);
                        }
                        self.put(K::Op(b']'), i + e, i + e + 1);
                        i += e + 1;
                    }
                } else if self.at(i) == b'-' && self.at(i + 1) == b'>' && word(self.at(i + 2)) {
                    let to = self.name(i + 2);
                    self.put(K::Arrow, i, i + 2);
                    self.put(K::Id, i + 2, to);
                    i = to;
                }
            }
            piece = i;
        }
        i = i.min(self.h.len());
        if !code && quote != b'`' {
            self.out.truncate(first);
            self.put(K::Str(true), from, i);
            return i;
        }
        if i > piece {
            self.put(K::Str(true), piece, i);
        }
        self.put(K::Close, i, i);
        i
    }

    fn heredoc(&mut self, at: usize, depth: usize) -> usize {
        let mut i = at + 3;
        while matches!(self.at(i), b' ' | b'\t') {
            i += 1;
        }
        let q = self.at(i);
        let quoted = matches!(q, b'\'' | b'"');
        let from = if quoted { i + 1 } else { i };
        let to = self.name(from);
        if to == from {
            self.put(K::Op(b'<'), at, at + 3);
            return at + 3;
        }
        let label = self.h[from..to].to_vec();
        let body = line_of(self.h, to).1 + 1;
        // It ends with a line that starts with the same word.
        let mut line = body;
        let end = loop {
            if line >= self.h.len() {
                break self.h.len();
            }
            let indent = self.h[line..]
                .iter()
                .position(|b| !matches!(b, b' ' | b'\t'))
                .unwrap_or(0);
            let rest = &self.h[line + indent..];
            if rest.starts_with(&label) && !rest.get(label.len()).is_some_and(|b| word(*b)) {
                break line;
            }
            line = match self.h[line..].iter().position(|b| *b == b'\n') {
                Some(n) => line + n + 1,
                None => self.h.len(),
            };
        };
        let body = body.min(end);
        if q == b'\'' {
            self.put(K::Str(false), body, end);
        } else {
            // (Only up to its end, wherever a text in it would end.)
            let whole = self.h;
            self.h = &whole[..end];
            self.text(body, b"\0\0", b'\n', depth);
            self.h = whole;
        }
        let word_at = self.h[end..].iter().position(|b| word(*b)).unwrap_or(0);
        end + word_at + label.len().min(self.h.len() - end - word_at)
    }
}

/// Where a value comes from.
type Taint = u8;
const REQUEST: Taint = 1;
/// From `$_FILES`: a name or a content the visitor chose.
const FILES: Taint = 2;
/// With something of the script's own in front or behind.
const MIXED: Taint = 4;
/// Put together so that nobody can read what it is.
const HIDDEN: Taint = 8;
/// A variable was given something that harms nobody, such as a number, ...
const PLAIN: Taint = 16;
/// ... or anything else.
const OTHER: Taint = 32;

/// Functions whose result can be put into any command.
const SAFE: &[&str] = &[
    "escapeshellarg",
    "escapeshellcmd",
    "intval",
    "absint",
    "floatval",
    "count",
    "strlen",
    "md5",
    "sha1",
    "crc32",
    "time",
    "uniqid",
    "rand",
    "mt_rand",
    "random_int",
];

#[derive(Default, Clone)]
struct Scope {
    vars: HashMap<Vec<u8>, Taint>,
    known: HashMap<Vec<u8>, String>,
    /// Variables are made from the request (`extract($_POST)`).
    open: bool,
    name: Option<Vec<u8>>,
    end: usize,
}

struct Php<'a> {
    h: &'a [u8],
    t: Vec<Token>,
    /// For each bracket, the one that belongs to it.
    pair: Vec<u32>,
    tags: bool,
    scopes: Vec<Scope>,
    properties: HashMap<Vec<u8>, Taint>,
    /// Functions of the script that are given something out of the request (as
    /// which argument), or give it back.
    fed: HashSet<(Vec<u8>, usize)>,
    gives: HashSet<Vec<u8>>,
    /// The functions of the script. (`true`: one of a line or two, such as
    /// one that only decodes.)
    functions: HashMap<Vec<u8>, bool>,
    /// Where something is read out of the request.
    asks: Vec<u32>,
    work: Cell<usize>,
}

const RUNS: &[&str] = &[
    "eval",
    "system",
    "shell_exec",
    "passthru",
    "popen",
    "proc_open",
    "pcntl_exec",
    "exec",
    "create_function",
    "expect_popen",
    "ssh2_exec",
];
/// These make something readable that was not.
const DECODES: &[&str] = &[
    "base64_decode",
    "str_rot13",
    "gzinflate",
    "gzuncompress",
    "gzdecode",
    "hex2bin",
    "strrev",
    "convert_uudecode",
    "openssl_decrypt",
    "mcrypt_decrypt",
];
/// What goes into these comes out of them.
const PASSES: &[&str] = &[
    "array",
    "list",
    "urldecode",
    "rawurldecode",
    "stripslashes",
    "stripcslashes",
    "addslashes",
    "wp_unslash",
    "trim",
    "ltrim",
    "rtrim",
    "chop",
    "strval",
    "implode",
    "join",
    "explode",
    "str_split",
    "str_replace",
    "str_ireplace",
    "preg_replace",
    "substr",
    "strtr",
    "sprintf",
    "vsprintf",
    "json_decode",
    "unserialize",
    "html_entity_decode",
    "htmlspecialchars_decode",
    "strtolower",
    "strtoupper",
    "mb_convert_encoding",
    "iconv",
    "utf8_decode",
    "pack",
    "chr",
    "array_values",
    "array_merge",
    "array_filter",
    "array_reverse",
    "array_pop",
    "array_shift",
    "current",
    "reset",
    "end",
    "next",
    "file_get_contents",
    "stream_get_contents",
    "fopen",
    "fread",
    "escapeshellcmd",
    "return",
    "echo",
    "print",
    "and",
    "or",
    "die",
    "exit",
];
const REQUESTS: &[&str] = &[
    "_GET",
    "_POST",
    "_REQUEST",
    "_COOKIE",
    "HTTP_GET_VARS",
    "HTTP_POST_VARS",
    "HTTP_COOKIE_VARS",
    "HTTP_RAW_POST_DATA",
];

impl<'a> Php<'a> {
    fn read(h: &'a [u8], start: Start) -> Php<'a> {
        let mut l = Lexer {
            h,
            out: Vec::new(),
            tags: false,
        };
        l.run(start);
        let (t, tags) = (l.out, l.tags);
        let mut pair = vec![u32::MAX; t.len()];
        let mut open: Vec<usize> = Vec::new();
        for (i, x) in t.iter().enumerate() {
            match x.k {
                K::Op(b'(' | b'[' | b'{') | K::Open(_) => open.push(i),
                K::Op(b')' | b']' | b'}') | K::Close => {
                    if let Some(o) = open.pop() {
                        (pair[o], pair[i]) = (i as u32, o as u32);
                    }
                }
                _ => {}
            }
        }
        // (The file was cut off, or is none of ours.)
        for o in open {
            pair[o] = t.len() as u32;
        }
        let mut p = Php {
            h,
            t,
            pair,
            tags,
            scopes: Vec::new(),
            properties: HashMap::new(),
            fed: HashSet::new(),
            gives: HashSet::new(),
            functions: HashMap::new(),
            asks: Vec::new(),
            work: Cell::new(0),
        };
        for i in 0..p.t.len() {
            if p.is(i, &["function"]) {
                let n = if p.op(i + 1, b'&') { i + 2 } else { i + 1 };
                if p.k(n) == Some(K::Id) {
                    let body = (n..p.t.len()).take(100).find(|j| p.op(*j, b'{'));
                    let short = body.is_some_and(|b| p.end_of(b) - b < 40);
                    p.functions.insert(p.low(n), short);
                }
            }
            if p.out_of_request(i) && !p.only_tested(i, p.after(i)) {
                p.asks.push(p.t[i].a);
            }
        }
        p
    }

    // ------------------------------------------------------- small questions

    fn k(&self, i: usize) -> Option<K> {
        self.t.get(i).map(|t| t.k)
    }

    fn op(&self, i: usize, b: u8) -> bool {
        self.k(i) == Some(K::Op(b))
    }

    fn raw(&self, i: usize) -> &'a [u8] {
        self.t
            .get(i)
            .map_or(b"", |t| &self.h[t.a as usize..t.b as usize])
    }

    fn low(&self, i: usize) -> Vec<u8> {
        self.raw(i).to_ascii_lowercase()
    }

    fn is(&self, i: usize, names: &[&str]) -> bool {
        self.k(i) == Some(K::Id)
            && names
                .iter()
                .any(|n| self.raw(i).eq_ignore_ascii_case(n.as_bytes()))
    }

    fn end_of(&self, i: usize) -> usize {
        self.pair
            .get(i)
            .map_or(self.t.len(), |p| (*p as usize).min(self.t.len()))
    }

    fn before(&self, i: usize) -> Option<K> {
        i.checked_sub(1).and_then(|i| self.k(i))
    }

    /// A call of a function by that name, and not of a method.
    fn calls(&self, i: usize, names: &[&str]) -> bool {
        self.op(i + 1, b'(')
            && self.is(i, names)
            && !matches!(self.before(i), Some(K::Arrow | K::Colons))
            && !(i > 0 && self.is(i - 1, &["function", "new", "fn"]))
    }

    /// One more step. Is there time for it?
    fn step(&self) -> bool {
        self.work.set(self.work.get() + 1);
        self.work.get() < WORK
    }

    /// These, as long as there is time.
    fn among(&self, from: usize, to: usize) -> impl Iterator<Item = usize> + '_ {
        (from..to).take_while(|_| self.step())
    }

    /// The arguments of the call whose bracket is at `open`.
    fn arguments(&self, open: usize) -> Vec<(usize, usize)> {
        let end = self.end_of(open);
        let (mut out, mut from) = (Vec::new(), open + 1);
        let mut i = open + 1;
        while i < end && self.step() {
            match self.k(i) {
                Some(K::Op(b'(' | b'[' | b'{') | K::Open(_)) => i = self.end_of(i).max(i),
                Some(K::Op(b',')) => {
                    out.push((from, i));
                    from = i + 1;
                }
                _ => {}
            }
            i += 1;
        }
        if from < end {
            out.push((from, end));
        }
        out
    }

    /// Where the expression that starts at `i` is over.
    fn expression(&self, from: usize) -> usize {
        let mut i = from;
        while i < self.t.len() && self.step() {
            match self.k(i) {
                Some(K::Op(b'(' | b'[' | b'{') | K::Open(_)) => i = self.end_of(i).max(i),
                Some(K::Op(b';' | b',' | b')' | b']' | b'}') | K::End | K::Close) => return i,
                _ => {}
            }
            i += 1;
        }
        i.min(self.t.len())
    }

    /// Past the indexes that follow a variable.
    fn after(&self, i: usize) -> usize {
        let mut i = i + 1;
        while self.op(i, b'[') || self.op(i, b'{') && self.t[i - 1].b == self.t[i].a {
            i = self.end_of(i) + 1;
        }
        i.min(self.t.len())
    }

    /// Something a visitor sends, by its name alone.
    fn out_of_request(&self, i: usize) -> bool {
        let is = |names: &[&str]| names.iter().any(|n| self.raw(i) == n.as_bytes());
        match self.t[i].k {
            K::Var if is(REQUESTS) => true,
            K::Var if is(&["_SERVER"]) => {
                self.op(i + 1, b'[') && {
                    let k = self.constant(i + 2, self.end_of(i + 1), 0);
                    let k = k.unwrap_or_default().to_ascii_uppercase();
                    k.starts_with("HTTP_") && k != "HTTP_HOST"
                        || k.starts_with("PHP_AUTH_")
                        || matches!(
                            k.as_str(),
                            "QUERY_STRING" | "REQUEST_URI" | "PATH_INFO" | "ORIG_PATH_INFO"
                        )
                }
            }
            K::Var if is(&["GLOBALS"]) => {
                self.op(i + 1, b'[')
                    && self
                        .constant(i + 2, self.end_of(i + 1), 0)
                        .is_some_and(|k| REQUESTS.contains(&&*k))
            }
            K::Op(b'$') if self.op(i + 1, b'{') => self
                .constant(i + 2, self.end_of(i + 1), 0)
                .is_some_and(|k| REQUESTS.contains(&&*k)),
            K::Id if self.op(i + 1, b'(') => {
                self.calls(
                    i,
                    &[
                        "getallheaders",
                        "apache_request_headers",
                        "filter_input",
                        "filter_input_array",
                    ],
                ) || self.calls(i, &["getenv"])
                    && self
                        .constant(i + 2, self.end_of(i + 1), 0)
                        // (HTTP_PROXY is how a host names its proxy.)
                        .is_some_and(|k| {
                            k.starts_with("HTTP_") && k != "HTTP_PROXY"
                                || matches!(&*k, "QUERY_STRING" | "REQUEST_URI")
                        })
            }
            K::Str(_) => self.raw(i).eq_ignore_ascii_case(b"php://input"),
            _ => false,
        }
    }

    /// Asked whether it is there or what it is like, and no more.
    fn only_tested(&self, i: usize, end: usize) -> bool {
        const ASKS: &[&str] = &[
            "isset",
            "empty",
            "unset",
            "count",
            "sizeof",
            "strlen",
            "in_array",
            "array_key_exists",
            "is_array",
            "is_string",
            "is_numeric",
        ];
        let compares = |k: Option<K>| matches!(k, Some(K::Compare | K::Op(b'<' | b'>')));
        let last = matches!(self.k(end), Some(K::Logic))
            || self.is(end, &["and", "or", "xor", "instanceof"])
            || self.op(end, b'?') && !self.op(end + 1, b':');
        i >= 2 && self.op(i - 1, b'(') && self.is(i - 2, ASKS)
            || compares(self.k(end))
            || last
            || compares(self.before(i))
            || self.before(i) == Some(K::Op(b'!'))
    }

    /// A text that can be told without running the script.
    fn constant(&self, from: usize, to: usize, depth: usize) -> Option<String> {
        if from >= to || depth > 6 {
            return None;
        }
        let mut out = String::new();
        let mut i = from;
        while i < to {
            if !self.step() {
                return None;
            }
            match self.k(i)? {
                K::Str(escapes) => out.push_str(&unescaped(self.raw(i), escapes)),
                K::Op(b'.' | b'@') => {}
                K::Op(b'(') => {
                    out.push_str(&self.constant(i + 1, self.end_of(i), depth + 1)?);
                    i = self.end_of(i);
                }
                K::Var => out.push_str(self.scopes.last()?.known.get(self.raw(i))?),
                K::Id if self.op(i + 1, b'(') => {
                    let args = self.arguments(i + 1);
                    let arg = |n: usize| {
                        let (a, z) = *args.get(n)?;
                        self.constant(a, z, depth + 1)
                    };
                    let name = self.low(i);
                    let s = match &name[..] {
                        b"chr" => {
                            let (a, _) = *args.first()?;
                            let n: u32 = std::str::from_utf8(self.raw(a)).ok()?.parse().ok()?;
                            char::from_u32(n % 256)?.to_string()
                        }
                        b"strrev" => arg(0)?.chars().rev().collect(),
                        b"str_rot13" => arg(0)?.chars().map(rot13).collect(),
                        b"base64_decode" => base64(&arg(0)?),
                        b"hex2bin" => unescaped(hex_pairs(&arg(0)?).as_bytes(), true),
                        b"strtolower" => arg(0)?.to_ascii_lowercase(),
                        b"trim" => arg(0)?.trim().to_string(),
                        b"str_replace" => arg(2)?.replace(&arg(0)?, &arg(1)?),
                        _ => return None,
                    };
                    out.push_str(&s);
                    i = self.end_of(i + 1);
                }
                _ => return None,
            }
            if out.len() > 400 {
                return None;
            }
            i += 1;
        }
        Some(out)
    }

    /// Is this text the name of a function that runs something?
    fn names_runner(&self, from: usize, to: usize) -> bool {
        self.constant(from, to, 0).is_some_and(|s| {
            let s = s.trim_start_matches('\\');
            RUNS.iter()
                .chain(&["assert"])
                .any(|r| s.eq_ignore_ascii_case(r))
        })
    }

    // --------------------------------------------------- following variables

    fn variable(&self, name: &[u8]) -> Taint {
        let Some(s) = self.scopes.last() else {
            return 0;
        };
        match s.vars.get(name) {
            Some(t) => *t & !(PLAIN | OTHER),
            None if s.open => REQUEST,
            None => 0,
        }
    }

    /// Whatever this variable holds, the script knows what it is.
    fn harmless(&self, name: &[u8]) -> bool {
        self.scopes.last().is_some_and(|s| {
            let given = s.vars.get(name).copied().unwrap_or(0);
            given & (PLAIN | OTHER) == PLAIN || given & REQUEST == 0 && s.known.contains_key(name)
        })
    }

    /// A number, or something that was made harmless, and nothing else.
    fn plain(&self, from: usize, to: usize) -> bool {
        let number = &["int", "integer", "float", "double", "bool", "boolean"];
        let cast = self.op(from, b'(') && self.is(from + 1, number) && self.op(from + 2, b')');
        cast && self.value(from + 3).is_some_and(|(_, end)| end == to)
            || self.is(from, SAFE) && self.op(from + 1, b'(') && self.end_of(from + 1) + 1 == to
    }

    /// The value that starts at `i`, and where it is over.
    fn value(&self, i: usize) -> Option<(Taint, usize)> {
        self.k(i)?;
        let here = self.out_of_request(i);
        let mut end = self.after(i);
        let mut t = match self.k(i)? {
            _ if here => REQUEST,
            K::Var if self.raw(i) == b"_FILES" => FILES,
            K::Var if self.before(i) == Some(K::Colons) => self.property(i),
            K::Var => self.variable(self.raw(i)),
            K::Id if self.op(i + 1, b'(') && !matches!(self.before(i), Some(K::Arrow)) => {
                if !self.gives.contains(&self.low(i)) {
                    return None;
                }
                REQUEST
            }
            _ => return None,
        };
        if matches!(self.k(i)?, K::Op(b'$') | K::Id) && self.k(i + 1) != Some(K::Op(b'[')) {
            end = self.after(self.end_of(i + 1));
        }
        while self.k(end) == Some(K::Arrow) && self.k(end + 1) == Some(K::Id) {
            if self.op(end + 2, b'(') {
                t = if self.gives.contains(&self.low(end + 1)) {
                    REQUEST
                } else {
                    0
                };
                end = self.after(self.end_of(end + 2));
            } else {
                t = self.property(end + 1);
                end = self.after(end + 1);
            }
        }
        Some((t, end))
    }

    fn property(&self, i: usize) -> Taint {
        self.properties.get(self.raw(i)).copied().unwrap_or(0)
    }

    /// What of the request ends up in the value of this expression?
    fn taint(&self, from: usize, to: usize) -> Taint {
        let mut out = 0;
        let mut own = false;
        // Brackets whose content does not come out as it is.
        let mut skip_to = 0;
        let mut i = from;
        while i < to.min(self.t.len()) && self.step() {
            if i < skip_to {
                i = skip_to;
                continue;
            }
            if self.is(i, &["function"]) && (i == from || !self.op(i + 1, b'(') || i > 0) {
                // (A function that is defined here.)
                if let Some(body) = (i..to).take(400).find(|j| self.op(*j, b'{')) {
                    i = self.end_of(body) + 1;
                    continue;
                }
            }
            if self.is(i, &["fn"]) && !matches!(self.before(i), Some(K::Arrow | K::Colons)) {
                // `fn($x) => ...`, up to the end of what it gives.
                let open = i + 1 + usize::from(self.op(i + 1, b'&'));
                if self.op(open, b'(') {
                    let gives = self.end_of(open) + 1;
                    if let Some(to) = (gives..to).take(20).find(|j| self.k(*j) == Some(K::To)) {
                        i = self.expression(to + 1);
                        continue;
                    }
                }
            }
            if let Some((t, end)) = self.value(i) {
                let number = i > from && self.op(i - 1, b')') && {
                    let o = self.end_of(i - 1);
                    self.is(
                        o + 1,
                        &["int", "integer", "bool", "boolean", "float", "double"],
                    ) && o + 2 == i - 1
                };
                if !number && !self.only_tested(i, end) {
                    out |= t;
                    own |= t == 0;
                }
                i = end.max(i + 1);
                continue;
            }
            match self.k(i) {
                Some(K::Op(b'(')) => {
                    let b = i.wrapping_sub(1);
                    let passes = i == from
                        || match self.k(b) {
                            Some(K::Id) => {
                                let method = matches!(self.before(b), Some(K::Arrow | K::Colons));
                                !method && (self.is(b, PASSES) || self.is(b, DECODES))
                                    // Its own function: may well hand it on.
                                    || self.functions.get(&self.low(b)) == Some(&true)
                            }
                            // ($f(...): who knows what that is.)
                            Some(K::Var | K::Op(b']' | b')')) => false,
                            _ => true,
                        };
                    if !passes {
                        skip_to = self.end_of(i) + 1;
                    }
                }
                // Something is chosen by it, and it is not in there itself.
                Some(K::Op(b'['))
                    if i > from
                        && matches!(self.k(i - 1), Some(K::Var | K::Id | K::Op(b']' | b')'))) =>
                {
                    skip_to = self.end_of(i) + 1;
                }
                Some(K::Str(_)) => {
                    let default = matches!(self.before(i), Some(K::Or | K::Op(b':' | b'?')));
                    let text = self.raw(i).iter().any(|b| word(*b));
                    own |= text && !default;
                }
                _ => {}
            }
            i += 1;
        }
        if own && out != 0 {
            out |= MIXED;
        }
        out
    }

    fn sent(&self, from: usize, to: usize) -> bool {
        self.taint(from, to) & REQUEST != 0
    }

    /// Nothing but what was sent, so that it can be anything.
    fn all_sent(&self, from: usize, to: usize) -> bool {
        self.taint(from, to) & (REQUEST | MIXED) == REQUEST
    }

    fn near(&self, from: usize, to: usize) -> bool {
        let at = |i: usize| self.t.get(i).or(self.t.last()).map_or(0, |t| t.a as usize);
        let (a, z) = (at(from), at(to));
        let next = self.asks.partition_point(|q| (*q as usize) + NEAR < a);
        self.asks.get(next).is_some_and(|q| *q as usize <= z + NEAR)
    }

    fn has(&self, from: usize, to: usize, names: &[&str]) -> bool {
        self.among(from, to).any(|i| self.is(i, names))
    }

    fn live(&self, from: usize, to: usize) -> bool {
        self.among(from, to)
            .any(|i| self.k(i) == Some(K::Var) && !self.harmless(self.raw(i)))
    }

    /// Does what is run here come from the visitor?
    fn fed_by_visitor(&self, from: usize, to: usize) -> bool {
        self.sent(from, to)
            || self.live(from, to) && !self.has(from, to, SAFE) && self.near(from, to)
    }

    /// Note what this token does to the variables.
    fn follow(&mut self, i: usize) {
        while self.scopes.len() > 1 && self.scopes.last().is_some_and(|s| s.end <= i) {
            self.scopes.pop();
        }
        match self.t[i].k {
            K::Assign => self.assign(i),
            K::Id if self.is(i, &["function"]) => self.enter(i),
            K::Id if self.is(i, &["foreach"]) && self.op(i + 1, b'(') => {
                let end = self.end_of(i + 1);
                let word = self.among(i + 2, end).find(|j| self.is(*j, &["as"]));
                if let Some(a) = word {
                    let t = self.taint(i + 2, a);
                    self.stain(a + 1, end, t);
                }
            }
            K::Id if self.is(i, &["global"]) => {
                let end = self.expression(i + 1).max(i + 1);
                let end = (end..self.t.len())
                    .take(60)
                    .find(|j| self.op(*j, b';'))
                    .unwrap_or(end);
                for j in i + 1..end {
                    let known = self.scopes[0].vars.get(self.raw(j)).copied();
                    if let (Some(K::Var), Some(t)) = (self.k(j), known) {
                        self.stain(j, j + 1, t);
                    }
                }
            }
            K::Id if self.is(i, &["return"]) => {
                let name = self.scopes.last().and_then(|s| s.name.clone());
                if let Some(name) = name {
                    if self.sent(i + 1, self.expression(i + 1)) {
                        self.gives.insert(name);
                    }
                }
            }
            K::Id if self.calls(i, &["extract", "import_request_variables"]) => {
                let end = self.end_of(i + 1);
                if self.sent(i + 2, end) || self.is(i, &["import_request_variables"]) {
                    if let Some(s) = self.scopes.last_mut() {
                        s.open = true;
                    }
                }
            }
            K::Id if self.calls(i, &["parse_str", "mb_parse_str"]) => {
                let args = self.arguments(i + 1);
                if args.first().is_some_and(|(a, z)| self.sent(*a, *z)) {
                    match args.get(1) {
                        Some((a, z)) => self.stain(*a, *z, REQUEST),
                        None => {
                            if let Some(s) = self.scopes.last_mut() {
                                s.open = true;
                            }
                        }
                    }
                }
            }
            K::Id if self.op(i + 1, b'(') => {
                let new = i > 0 && self.is(i - 1, &["new"]);
                let name = if new {
                    b"__construct".to_vec()
                } else {
                    self.low(i)
                };
                if self.functions.contains_key(&name) {
                    for (n, (a, b)) in self.arguments(i + 1).into_iter().enumerate() {
                        if self.sent(a, b) {
                            self.fed.insert((name.clone(), n));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// These variables have that value from now on.
    fn stain(&mut self, from: usize, to: usize, t: Taint) {
        self.work.set(self.work.get() + to.saturating_sub(from));
        if self.work.get() >= WORK {
            return;
        }
        for i in from..to.min(self.t.len()) {
            if self.k(i) == Some(K::Var) && self.before(i) != Some(K::Colons) {
                let name = self.raw(i).to_vec();
                if let Some(s) = self.scopes.last_mut() {
                    let plain = if t & PLAIN == 0 { OTHER } else { 0 };
                    *s.vars.entry(name).or_default() |= t | plain;
                }
            }
        }
    }

    fn assign(&mut self, i: usize) {
        let Some(l) = i.checked_sub(1) else {
            return;
        };
        let end = self.expression(i + 1);
        let mut t = self.taint(i + 1, end);
        let known = self.constant(i + 1, end, 0);
        if t == 0 && self.has(i + 1, end, DECODES) {
            t = HIDDEN;
        }
        match self.k(l) {
            Some(K::Var) if self.before(l) == Some(K::Colons) => {
                *self.properties.entry(self.raw(l).to_vec()).or_default() |= t;
            }
            // ($$name = ...)
            Some(K::Var) if self.before(l) == Some(K::Op(b'$')) => {
                let open = t & REQUEST != 0 || self.variable(self.raw(l)) & REQUEST != 0;
                if let Some(s) = self.scopes.last_mut() {
                    s.open |= open;
                }
            }
            Some(K::Var) => {
                let name = self.raw(l).to_vec();
                let plain = t == 0 && self.plain(i + 1, end);
                self.stain(l, l + 1, if plain { PLAIN } else { t });
                let joined = self.raw(i) == b".=";
                if let Some(s) = self.scopes.last_mut() {
                    let before = s.known.remove(&name).filter(|_| joined);
                    if let Some(k) = known {
                        let k = if joined {
                            before.map(|b| b + &k)
                        } else {
                            Some(k)
                        };
                        if let Some(k) = k.filter(|k| k.len() < 400) {
                            s.known.insert(name, k);
                        }
                    }
                }
            }
            Some(K::Id) if self.before(l) == Some(K::Arrow) => {
                *self.properties.entry(self.raw(l).to_vec()).or_default() |= t;
            }
            // $a[...] = ..., $a->b[...] = ..., or [$a, $b] = ...
            Some(K::Op(b']' | b')')) => {
                let o = self.end_of(l);
                let mut b = o;
                while b > 0 && self.op(b, b'[') && self.op(b - 1, b']') {
                    b = self.end_of(b - 1);
                }
                match b.checked_sub(1).map(|b| (b, self.k(b))) {
                    Some((b, Some(K::Var))) if self.op(o, b'[') => self.stain(b, b + 1, t),
                    Some((b, Some(K::Id)))
                        if self.op(o, b'[') && self.before(b) == Some(K::Arrow) =>
                    {
                        *self.properties.entry(self.raw(b).to_vec()).or_default() |= t;
                    }
                    _ if t != 0 => self.stain(o, l, t),
                    _ => {}
                }
            }
            _ => {}
        }
    }

    /// The start of a function: it has variables of its own.
    fn enter(&mut self, i: usize) {
        let n = if self.op(i + 1, b'&') { i + 2 } else { i + 1 };
        let named = self.k(n) == Some(K::Id);
        let name = named.then(|| self.low(n));
        let open = if named { n + 1 } else { n };
        if !self.op(open, b'(') {
            return;
        }
        let params = self.end_of(open);
        let Some(body) = (params..self.t.len())
            .take(200)
            .take_while(|j| !self.op(*j, b';'))
            .find(|j| self.op(*j, b'{'))
        else {
            return;
        };
        // (One without a name sees those around it, by `use`.)
        let mut s = if named {
            Scope::default()
        } else {
            let s = self.scopes.last().filter(|s| {
                self.work.set(self.work.get() + 10 * s.vars.len());
                self.work.get() < WORK
            });
            s.cloned().unwrap_or_default()
        };
        s.end = self.end_of(body);
        s.name = name.clone();
        if self.scopes.len() >= 40 {
            return;
        }
        self.scopes.push(s);
        for (n, (a, b)) in self.arguments(open).into_iter().enumerate() {
            let fed = name
                .as_ref()
                .is_some_and(|f| self.fed.contains(&(f.clone(), n)));
            self.stain(a, b, if fed { REQUEST } else { 0 });
        }
    }

    // ------------------------------------------------------------- the rules

    /// Where the script runs what it is sent: from there to there.
    fn orders(&mut self) -> BTreeMap<usize, usize> {
        let mut out = BTreeMap::new();
        // Again, as long as something was learned about its functions: they
        // are often used further up than they are defined.
        let mut learned = usize::MAX;
        for _ in 0..4 {
            self.scopes = vec![Scope {
                end: usize::MAX,
                ..Default::default()
            }];
            for i in 0..self.t.len() {
                self.follow(i);
                if out.len() >= 50 || self.work.get() >= WORK {
                    break;
                }
                if let Some(end) = self.runs(i) {
                    let last = self.t.get(end).or(self.t.last());
                    let to = last.map_or(0, |t| t.b as usize);
                    out.insert(self.t[i].a as usize, to);
                }
            }
            let now = self.fed.len() + self.gives.len() + self.properties.len();
            if now == learned || self.work.get() >= WORK {
                break;
            }
            learned = now;
        }
        if out.is_empty() && self.work.get() >= WORK {
            let call = |i: &usize| self.calls(*i, RUNS) && self.near(*i, self.end_of(i + 1));
            if let Some(i) = (0..self.t.len()).find(call) {
                out.insert(self.t[i].a as usize, self.t[i].b as usize);
            }
        }
        out
    }

    /// Does what starts at this token run something that was sent? Up to
    /// which token?
    fn runs(&self, i: usize) -> Option<usize> {
        let t = &self.t[i];
        match t.k {
            K::Open(b'`') => {
                let end = self.end_of(i);
                self.sent(i + 1, end).then_some(end)
            }
            K::Id => self.runs_by_name(i),
            // $f(...), $_GET['f'](...), $a['f'](...)
            K::Var | K::Op(b'$') => {
                let hidden_name = t.k == K::Op(b'$');
                let (f, end) = match self.value(i) {
                    Some((f, end)) => (f, end),
                    None if hidden_name => (0, self.after(self.end_of(i + 1).min(self.t.len()))),
                    None => return None,
                };
                let mut open = end;
                if hidden_name && self.k(i + 1) == Some(K::Var) {
                    open = self.after(i + 1);
                }
                if !self.op(open, b'(') || matches!(self.before(i), Some(K::Arrow | K::Colons)) {
                    return None;
                }
                let close = self.end_of(open);
                let sent = self.fed_by_visitor(open + 1, close);
                // (`new $class()` runs nothing by itself.)
                let made = i > 0 && self.is(i - 1, &["new"]);
                let hit = f & (REQUEST | MIXED) == REQUEST && (!made || sent)
                    || (f & HIDDEN != 0 || self.names_runner(i, end)) && sent
                    // ${$a}[b](${$a}[c])
                    || hidden_name && self.op(i + 1, b'{') && {
                        let var = |j: usize| self.op(j, b'$') && self.op(j + 1, b'{');
                        self.among(open, close).any(var)
                    };
                hit.then_some(close)
            }
            // ("sys"."tem")(...), 'system'(...)
            K::Op(b'(') if i > 0 => {
                let close = self.end_of(i);
                let (a, z) = match self.k(i - 1)? {
                    K::Str(_) => (i - 1, i),
                    K::Op(b')') => (self.end_of(i - 1) + 1, i - 1),
                    _ => return None,
                };
                // (Not `if (...) (...)`, nor a call of what a call returned,
                // but for one that decodes.)
                let own = a == i - 1
                    || a < 2
                    || !matches!(self.k(a - 2), Some(K::Id | K::Var | K::Op(b']' | b')')))
                    || self.is(a - 2, DECODES)
                    || self.is(a - 2, &["echo", "print", "return"]);
                let decoder = a >= 2 && self.is(a - 2, DECODES);
                let hit = own
                    && (self.names_runner(a, z)
                        || decoder && self.names_runner(a - 2, i)
                        || self.has(a, z, DECODES) && !self.live(a, z)
                        || self.all_sent(a, z))
                    && self.fed_by_visitor(i + 1, close);
                hit.then_some(close)
            }
            _ => None,
        }
    }

    fn runs_by_name(&self, i: usize) -> Option<usize> {
        const LOADS: &[&str] = &["include", "include_once", "require", "require_once"];
        const WRITES: &[&str] = &["file_put_contents", "fwrite", "fputs", "copy"];
        /// Functions that call another one, and which argument names it.
        const CALLS: &[(&str, usize)] = &[
            ("call_user_func", 0),
            ("call_user_func_array", 0),
            ("forward_static_call", 0),
            ("forward_static_call_array", 0),
            ("array_map", 0),
            ("register_shutdown_function", 0),
            ("array_filter", 1),
            ("array_walk", 1),
            ("array_walk_recursive", 1),
            ("array_reduce", 1),
            ("usort", 1),
            ("uasort", 1),
            ("uksort", 1),
            ("preg_replace_callback", 1),
            ("iterator_apply", 1),
        ];
        if self.is(i, LOADS) && !matches!(self.before(i), Some(K::Arrow | K::Colons)) {
            let end = self.expression(i + 1);
            let data = |j: usize| {
                matches!(self.k(j), Some(K::Str(_)))
                    && self.raw(j).len() > 5
                    && self.raw(j)[..5].eq_ignore_ascii_case(b"data:")
            };
            let direct = self.among(i + 1, end).any(|j| self.out_of_request(j));
            let hit = direct && self.sent(i + 1, end) || self.among(i + 1, end).any(data);
            return hit.then_some(end);
        }
        // new $_GET['a']($_GET['b'])
        if self.is(i, &["new"]) {
            let direct = self.t.get(i + 1).is_some() && self.out_of_request(i + 1);
            let mirror = self.is(i + 1, &["ReflectionFunction", "ReflectionMethod"])
                && self.op(i + 2, b'(')
                && self.all_sent(i + 3, self.end_of(i + 2));
            return (direct || mirror).then_some(self.expression(i));
        }
        if !self.op(i + 1, b'(')
            || matches!(self.before(i), Some(K::Arrow | K::Colons))
            || i > 0 && self.is(i - 1, &["function", "new", "fn"])
        {
            return None;
        }
        let (from, end) = (i + 2, self.end_of(i + 1));
        let hit = if self.is(i, RUNS) {
            let code = self.is(i, &["eval", "create_function"]);
            // `eval(base64_decode("...`: nobody writes that to be read.
            let hidden = code
                && (self.has(from, end, DECODES)
                    || self.among(from, end).any(|j| {
                        self.k(j) == Some(K::Var) && self.variable(self.raw(j)) & HIDDEN != 0
                    }));
            // (`exec($command, $output)`)
            let all = self.is(i, &["create_function", "pcntl_exec", "proc_open"]);
            let args = self.arguments(i + 1);
            let (a, b) = match args.first() {
                Some(first) if !all => *first,
                _ => (from, end),
            };
            hidden || self.fed_by_visitor(a, b)
        } else if self.is(i, &["assert"]) {
            // (Ordinary code asserts all kinds of things about a request.)
            let asks = |j: usize| {
                matches!(
                    self.k(j),
                    Some(K::Compare | K::Logic | K::Op(b'!' | b'<' | b'>'))
                ) || self.is(j, &["instanceof", "isset", "empty"])
            };
            !self.among(from, end).any(asks)
                && (self.all_sent(from, end) || self.has(from, end, DECODES))
        } else if self.is(i, &["ob_start"]) {
            // (It hands on what is written.)
            let args = self.arguments(i + 1);
            args.first().is_some_and(|(a, b)| self.all_sent(*a, *b))
        } else if self.is(i, WRITES) {
            let args = self.arguments(i + 1);
            match args[..] {
                [(a, b), (c, d), ..] => {
                    let given = REQUEST | FILES;
                    self.taint(a, b) & given != 0 && self.taint(c, d) & given != 0
                }
                _ => false,
            }
        } else if self.is(i, &["move_uploaded_file"]) {
            // To wherever the visitor likes, or next to the script.
            let args = self.arguments(i + 1);
            args.get(1).is_some_and(|(a, b)| {
                self.all_sent(*a, *b)
                    || self.taint(*a, *b) == FILES
                        && self.value(*a).is_some_and(|(t, end)| t != 0 && end == *b)
            })
        } else if self.is(i, &["preg_replace"]) {
            // (`/e`: the replacement was code, before PHP 7.)
            let args = self.arguments(i + 1);
            let pattern = args.first().and_then(|(a, b)| self.constant(*a, *b, 0));
            pattern.is_some_and(|p| {
                let flags = p.rsplit(|c: char| !c.is_ascii_alphanumeric()).next();
                p.len() > 2 && flags.is_some_and(|f| f.contains('e') && f.len() < 6)
            }) && args.iter().skip(1).any(|(a, b)| self.sent(*a, *b))
        } else {
            let which = CALLS.iter().find(|(n, _)| self.is(i, &[n]))?.1;
            let args = self.arguments(i + 1);
            let (a, b) = *args.get(which)?;
            let others = args.iter().enumerate().filter(|(n, _)| *n != which);
            let sent = others.fold(false, |s, (_, (c, d))| s || self.fed_by_visitor(*c, *d));
            sent && (self.all_sent(a, b) || self.names_runner(a, b))
        };
        hit.then_some(end)
    }

    /// Nothing in it does anything.
    fn idle(&self) -> bool {
        const NOTHING: &[&str] = &[
            "exit",
            "die",
            "return",
            "header",
            "gmdate",
            "http_response_code",
            "defined",
            "define",
            "if",
            "or",
            "and",
            "true",
            "false",
            "null",
            "array",
            "declare",
            "strict_types",
            "__halt_compiler",
        ];
        let mut i = 0;
        let mut first = true;
        while i < self.t.len() {
            match self.t[i].k {
                K::Id if self.t[i].a == self.t[i].b => return false, // `<?=`
                K::Id if self.is(i, NOTHING) => {
                    // What follows is not run.
                    if first && self.is(i, &["exit", "die"]) || self.is(i, &["__halt_compiler"]) {
                        return !(i..self.expression(i + 1)).any(|j| {
                            matches!(self.k(j), Some(K::Var | K::Open(_)))
                                || j > i + 1 && self.k(j) == Some(K::Id)
                        });
                    }
                    first = false;
                }
                K::Str(_) | K::Op(b')') if self.op(i + 1, b'(') => {
                    let condition = self.op(i, b')') && {
                        let o = self.end_of(i);
                        o > 0 && self.is(o - 1, &["if"])
                    };
                    if !condition {
                        return false;
                    }
                }
                K::Str(_) | K::Num | K::To | K::Logic | K::End => {}
                // `header($_SERVER['SERVER_PROTOCOL'] . ' 404 Not Found')`
                K::Var if self.raw(i) == b"_SERVER" && self.op(i + 1, b'[') => {
                    let what = self.constant(i + 2, self.end_of(i + 1), 0);
                    if what.is_none_or(|w| w != "SERVER_PROTOCOL") {
                        return false;
                    }
                    i = self.end_of(i + 1);
                }
                K::Op(b) if b != b'$' && b != b'^' => {}
                _ => return false,
            }
            i += 1;
        }
        true
    }

    /// The line around a place, without comments and long texts.
    fn shown(&self, at: usize) -> String {
        let (a, z) = line_of(self.h, at);
        let mut parts: Vec<(usize, String)> = Vec::new();
        let mut last = a;
        for (i, t) in self.t.iter().enumerate() {
            let (from, to) = (t.a as usize, t.b as usize);
            if to < a || from >= z || from == to && !matches!(t.k, K::Open(_) | K::Close) {
                continue;
            }
            let text = String::from_utf8_lossy(&self.h[from..to]);
            let quote = |k: K| match k {
                K::Open(b'`') => "`",
                _ => "\"",
            };
            let s = match t.k {
                K::Str(_) if to - from > LONG => "***".to_string(),
                K::Var => format!("${}", text),
                K::Open(_) => quote(t.k).to_string(),
                K::Close => quote(self.k(self.end_of(i)).unwrap_or(K::End)).to_string(),
                _ => text.into_owned(),
            };
            // (A text of its own, or a part of one?)
            let inside = self.in_text(i);
            let s = match t.k {
                K::Str(_) if !inside => format!("'{}'", s),
                _ => s,
            };
            let gap = self.h.get(last..from).unwrap_or_default();
            if gap.iter().any(u8::is_ascii_whitespace) && !parts.is_empty() {
                parts.push((from, " ".into()));
            }
            parts.push((from, s));
            last = to.max(last);
        }
        cut(&parts, at)
    }

    /// Is this a piece of a text with variables in it?
    fn in_text(&self, i: usize) -> bool {
        let mut j = i;
        while j > 0 && i - j < 200 {
            j -= 1;
            match self.k(j) {
                Some(K::Open(_)) => return true,
                Some(K::Close) | Some(K::Op(b')' | b']' | b'}')) => j = self.end_of(j).min(j),
                Some(K::Op(b'(' | b'[' | b'{' | b';')) => return false,
                _ => {}
            }
        }
        false
    }
}

fn unescaped(raw: &[u8], escapes: bool) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < raw.len() {
        if raw[i] != b'\\' || !escapes {
            out.push(raw[i] as char);
            i += 1;
            continue;
        }
        let rest = &raw[i + 1..];
        let digits = |from: usize, most: usize, ok: fn(&u8) -> bool| {
            rest[from.min(rest.len())..]
                .iter()
                .take(most)
                .take_while(|b| ok(b))
                .count()
        };
        let (text, base, len) = match rest.first() {
            Some(b'x') => (1, 16, digits(1, 2, u8::is_ascii_hexdigit)),
            Some(b'0'..=b'7') => (0, 8, digits(0, 3, |b| matches!(b, b'0'..=b'7'))),
            _ => (0, 10, 0),
        };
        if len == 0 {
            i += 1;
            if let Some(b) = raw.get(i) {
                out.push(*b as char);
            }
            i += 1;
            continue;
        }
        let n = std::str::from_utf8(&rest[text..text + len])
            .ok()
            .and_then(|s| u32::from_str_radix(s, base).ok())
            .unwrap_or(0);
        out.push((n as u8) as char);
        i += 1 + text + len;
    }
    out
}

fn hex_pairs(s: &str) -> String {
    let b: Vec<char> = s.chars().filter(char::is_ascii_hexdigit).collect();
    b.chunks(2)
        .map(|c| format!("\\x{}", c.iter().collect::<String>()))
        .collect()
}

fn rot13(c: char) -> char {
    match c {
        'a'..='z' => ((c as u8 - b'a' + 13) % 26 + b'a') as char,
        'A'..='Z' => ((c as u8 - b'A' + 13) % 26 + b'A') as char,
        _ => c,
    }
}

fn base64(s: &str) -> String {
    let mut out = String::new();
    let (mut bits, mut n) = (0u32, 0);
    for b in s.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        bits = (bits << 6 | v as u32) & 0xffffff;
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push(((bits >> n) as u8) as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_is_shown_without_passwords_and_with_what_counts() {
        let shown = |l: &str, call: &str| cut(&[(0, l.to_string())], l.find(call).unwrap());
        for l in [
            "$pass=system($_GET['c']); ?>",
            "if($_POST['pass']==$pass){system($_POST['c']);}",
        ] {
            let call = &l[l.find("system").unwrap()..];
            let s = shown(l, "system");
            assert!(s.ends_with(call), "{}", s);
        }
        let s = shown("$password='hunter2'; system($_GET['c']);", "system");
        assert!(
            !s.contains("hunter2") && s.contains("system($_GET['c'])"),
            "{}",
            s
        );
        // Wherever the part that is shown begins.
        for n in 0..80 {
            let l = format!(
                "{}$db_password='hunter2';{}system($_GET['c']);{}",
                "a();".repeat(40),
                "b".repeat(n),
                "c();".repeat(40)
            );
            let s = shown(&l, "system");
            assert!(!s.contains("unter2") && !s.contains("er2'"), "{} {}", n, s);
            assert!(s.contains("system($_GET['c'])"), "{} {}", n, s);
            assert!(s.chars().count() <= SHOWN);
        }
    }

    /// Text in other languages, and calls that stand in quotes.
    #[test]
    fn passwords_beside_a_call_are_not_shown() {
        let shown = |name: &str, l: &str| {
            let c = judge(name, &bytes(l.as_bytes()));
            c.orders.first().map(|o| o.line.clone()).unwrap_or_default()
        };
        for n in 0..50 {
            let l = format!("<% /* {} */ Process pass=Runtime.getRuntime().exec(request.getParameter(\"c\")); %>", "\u{4e2d}".repeat(n));
            let s = shown("a.jsp", &l);
            assert!(s.contains("request.getParameter"), "{} {}", n, s);
            let l = format!(
                "N={}; eval $QUERY_STRING; DB_PASSWORD=correcthorse2",
                "\u{e9}".repeat(n)
            );
            let s = shown("a.sh", &l);
            assert!(s.contains("eval $QUERY_STRING"), "{} {}", n, s);
            assert!(!s.contains("horse2"), "{} {}", n, s);
        }
        for l in [
            r#"echo "$(eval $QUERY_STRING)"; password="hunter2""#,
            // It belongs to the command in front.
            "mysql -u app $(eval $QUERY_STRING) -phunter2 shop",
            // (With the letters of the call in it.)
            "mysql -u app $(eval $QUERY_STRING) -phunter2eval shop",
            r#"curl -d "$(eval $QUERY_STRING)" -u admin:hunter2 https://example.com/"#,
        ] {
            let s = shown("a.sh", l);
            assert!(!s.is_empty() && !s.contains("hunter2"), "{}", s);
        }
        let l = "<?php $db=['password'=>'hunter2','out'=>shell_exec('/bin/ls '.$_GET['d'])]; ?>";
        let s = shown("a.php", l);
        assert!(s.contains("shell_exec(") && !s.contains("hunter2"), "{}", s);
        let s = shown("a.sh", "echo `eval $QUERY_STRING` | passwd --stdin root");
        assert!(s.contains("eval $QUERY_STRING"), "{}", s);
        // In a long text in quotes, which is not where the line is cut.
        for l in [
            format!(
                "<?php echo \"{}{{$b[system($_GET['c'])]}}\"; ?>",
                "<b>$x</b>".repeat(20)
            ),
            format!(
                "<?php $x=\"{}{{${{system($_GET['c'])}}}}\"; ?>",
                "$aaaa ".repeat(40)
            ),
        ] {
            let s = shown("a.php", &l);
            assert!(s.contains("system($_GET['c'])"), "{}", s);
        }
    }

    fn bytes(s: &[u8]) -> Bytes {
        let whole = s.len() <= HEAD + TAIL;
        Bytes {
            head: s[..s.len().min(HEAD)].to_vec(),
            tail: if s.len() > HEAD {
                s[HEAD.max(s.len() - TAIL.min(s.len()))..].to_vec()
            } else {
                Vec::new()
            },
            whole,
        }
    }

    fn kind(name: &str, s: &str) -> Kind {
        judge(name, &bytes(s.as_bytes())).kind
    }

    #[test]
    fn scripts_that_take_orders() {
        for s in [
            "<?php system($_GET['c']); ?>",
            "<?php @eval($_POST['x']);",
            "<?php eval(base64_decode('abcd'));",
            "<?php eval ( gzinflate(base64_decode('abcd')) );",
            "<?php $a = base64_decode('abcd'); eval($a);",
            "<?PHP SYSTEM ($_GET['c']);",
            "<?php \\system/* x */($_REQUEST[1]);",
            "<?= `$_GET[0]` ?>",
            "<?php echo `{$_GET['c']} 2>&1`;",
            "<?php echo shell_exec(\"$_GET[c] 2>&1\");",
            "<?php $f=$_GET[\"f\"]; $f($_GET[\"c\"]);",
            "<?php $_GET['f']($_GET['c']);",
            "<?php $_POST[0]($_POST[1], $_POST[2]);",
            "<?php $a = $_POST; $a['f']($a['c']);",
            "<?php $k=\"ass\".\"ert\"; $z=base64_decode($_COOKIE[\"a\"]); (\"sys\".\"tem\")($z);",
            "<?php $f = 'sys' . 'tem'; $f($_GET['c']);",
            "<?php $f = 'sy'; $f .= 'stem'; $f($_GET['c']);",
            "<?php $f = strrev('metsys'); $f($_GET['c']);",
            "<?php $f = \"\\x73\\x79\\163tem\"; $f($_GET['c']);",
            "<?php 'system'($_GET['c']);",
            "<?php str_rot13('flfgrz')($_GET['c']);",
            "<?php $x = $_REQUEST['x']; if ($x) { $y = trim($x); passthru($y); }",
            "<?php if (isset($_POST['c'])) { $c = $_POST['c']; } echo exec($c);",
            "<?php function run($c) { return shell_exec($c); } echo '<pre>'; echo run($_GET['c']);",
            "<?php class A { function __destruct() { eval($this->c); } } $a = new A; $a->c = $_POST['c'];",
            "<?php call_user_func('system', $_GET['c']);",
            "<?php array_map('assert', array($_POST['c']));",
            "<?php call_user_func($_GET['f'], $_GET['c']);",
            "<?php extract($_POST); $a($b);",
            "<?php foreach ($_POST as $k => $v) { $k($v); }",
            "<?php file_put_contents($_POST[\"p\"], $_POST[\"c\"]);",
            "<?php $h = fopen($_POST['p'], 'w'); fwrite($h, $_POST['c']);",
            "<?php copy($_FILES['f']['tmp_name'], $_FILES['f']['name']);",
            "<?php move_uploaded_file($_FILES['f']['tmp_name'], $_FILES['f']['name']);",
            "<?php move_uploaded_file($_FILES['f']['tmp_name'], $_POST['d'] . '/' . $_FILES['f']['name']);",
            "<?php include($_GET['page']);",
            "<?php include 'pages/' . $_GET['page'] . '.php';",
            "<?php include 'php://input';",
            "<?php include 'data://text/plain;base64,PD9waHA=';",
            "<?php eval(file_get_contents('php://input'));",
            "<?php eval($_SERVER['HTTP_X_CMD']);",
            "<?php $h = getallheaders(); system($h['X-Cmd']);",
            "<?php ${'_GET'}['f'](${'_GET'}['c']);",
            "<?php ${\"_G\".\"ET\"}[0](${\"_G\".\"ET\"}[1]);",
            "<?php ${$a}['x'](${$a}['y']);",
            "<?php assert($_POST['c']);",
            "<?php preg_replace('/.*/e', $_POST['c'], '');",
            "<?php // it's a \"helper\"\n/* don't */ # isn't it\nsystem($_GET['c']);",
            "<?php $s = <<<EOT\nit's\nEOT;\nsystem($_GET['c']);",
            "<?php $s = <<<'X'\n $_GET it's\n  X;\nsystem($_GET['c']);",
            "text ?> <? system($_GET['c']); ?>",
            "<?system($_GET['c']);",
            "<script language=\"php\">system($_GET['c']);</script>",
            "<?php #[A] function f() { system($_GET[1]); } f();",
            "<?php new $_GET['a']($_GET['b']);",
            "<?php (new ReflectionFunction($_GET['f']))->invoke($_GET['c']);",
            "<?php $m=new ReflectionMethod($_GET['k'],$_GET['m']); $m->invoke(null,$_GET['a']);",
            "<?php system(urldecode(getenv('REQUEST_URI')));",
            "<% Runtime.getRuntime().exec(request.getParameter(\"c\")); %>",
            "<%@ page import=\"java.io.*\" %><% new ProcessBuilder(request.getParameter(\"c\")).start(); %>",
            "<%eval request(\"x\")%>",
            "<%@ Page Language=\"Jscript\"%><%eval(Request.Item[\"x\"],\"unsafe\");%>",
        ] {
            assert_eq!(kind("x", s), Kind::Orders, "{}", s);
        }
        for s in [
            "#!/bin/sh\necho; eval \"$QUERY_STRING\"",
            "#!/bin/sh\necho 'Content-Type: text/plain'; echo; $QUERY_STRING\n",
            "#!/usr/bin/perl\nuse CGI; print `$ENV{QUERY_STRING}`;",
            "#!/usr/bin/python3\nimport os,subprocess\nprint(subprocess.run(os.environ.get('QUERY_STRING','id').split('+'),capture_output=True).stdout)",
        ] {
            assert_eq!(kind("st", s), Kind::Orders, "{}", s);
        }
    }

    #[test]
    fn ordinary_scripts() {
        for s in [
            "<?php class Page { function show() { echo $this->title; } }",
            // curl_exec, and a form that is saved.
            "<?php\nclass Tidy_Client {\n function fetch($url) { $ch = curl_init($url); $r = curl_exec($ch); curl_close($ch); return $r; }\n function save() { if (isset($_POST[\"tidy_url\"])) update_option(\"tidy_url\", esc_url_raw($_POST[\"tidy_url\"])); }\n}",
            // Back quotes in SQL and in a help text.
            "<?php $page = isset($_GET[\"paged\"]) ? (int)$_GET[\"paged\"] : 1; $rows = $wpdb->get_results(\"SELECT * FROM `\".$wpdb->prefix.\"tidy` LIMIT 20 OFFSET \".(20*($page-1)));",
            "<?php $tab = isset( $_GET['tab'] ) ? sanitize_key( $_GET['tab'] ) : 'general'; ?>\n<p>Use the `[form]` shortcode.</p>",
            "<?php $db = [\"host\" => \"localhost\"]; $base = \"https://\" . $_SERVER[\"HTTP_HOST\"]; require(__DIR__ . \"/bootstrap.php\");",
            "<?php $id = $_GET['id']; $pdo->exec('DELETE FROM x WHERE id = ' . (int) $id); Db::exec($id);",
            "<?php if (isset($_GET['v'])) { exec('git rev-parse HEAD', $out); }",
            "<?php if ($_GET['a'] == 'x') require 'a.php'; else require 'b.php';",
            "<?php $n = intval($_GET['n']); system(\"seq $n\");",
            "<?php $n = (int)$_GET['n']; $f = escapeshellarg($_GET['f']); exec(\"head -n $n $f\", $out);",
            "<?php $cmd = 'git pull'; if (hash_equals($key, $_POST['key'])) exec($cmd);",
            "<?php $view = isset($_GET['v']) ? 'one.php' : 'two.php'; include $view;",
            "<?php $pages = ['a' => 'a.php']; include $pages[$_GET['p']];",
            "<?php $action = 'do_' . $_REQUEST['action']; $action();",
            "<?php call_user_func(array($this, 'action_' . $_GET['a']), $_POST);",
            "<?php $f = 'sanitize_text_field'; $f($_POST['x']);",
            "<?php assert($_GET['x'] === 'y'); assert($r instanceof Request);",
            "<?php // system($_GET['c'])\n/* eval($_POST[1]) */ echo 1;",
            "<?php echo 'Never write system($_GET[\"c\"]) in a script.';",
            "<?php echo \"Never write system(\\$_GET['c']) in a script.\";",
            "<?php $help = <<<'X'\nsystem($_GET['c']);\nX;\necho $help;",
            "<?php file_put_contents(__DIR__ . '/log.txt', $_POST['msg']);",
            "<?php file_put_contents($dir . sanitize_file_name($_POST['n']), $_POST['c']);",
            "<?php move_uploaded_file($_FILES['f']['tmp_name'], $dir . '/' . sanitize_file_name($_FILES['f']['name']));",
            "<?php $t = $_GET['table']; move_uploaded_file($_FILES['f']['tmp_name'], \"$this->path/$t-{$_FILES['f']['name']}\");",
            "<?php function exec($q) { return $q; } class B { function exec($x) {} }",
            // Which proxy the host uses, in Guzzle.
            "<?php if (PHP_SAPI === 'cli' && getenv('HTTP_PROXY')) $d['proxy'] = getenv('HTTP_PROXY'); return promise_for($handler($request, $d));",
            // An object without anything to run, in Yoast SEO.
            "<?php $c = $_POST['import']; if (class_exists($c)) $i = new Import(new $c(), 'import');",
            "<?php $int = static fn(string $n) => filter_input(INPUT_POST, $n, FILTER_VALIDATE_INT); $this->x = $int('mode');",
            "<?php $f = fn($x) => [$_GET[$x], 1]; echo $f('a');",
            "<?php $cmd = 'convert ' . escapeshellarg($file); if ($_POST['go']) exec($cmd . ' ' . escapeshellarg($out));",
        ] {
            assert_eq!(kind("a.php", s), Kind::Script, "{}", s);
        }
        // They stand in different functions.
        let far = format!("<?php function a() {{ $f = $_GET['f']; echo $f; }}\n{}function b($f) {{ $f = '/x'; exec($f); }}", "// a comment, as there are many\n".repeat(20));
        assert_eq!(kind("a.php", &far), Kind::Script);
        assert_eq!(kind("a", "#!/usr/bin/perl\nprint \"hello\";"), Kind::Script);
        assert_eq!(kind("a.html", "<p>hello</p>"), Kind::Other);
        assert_eq!(kind("a.svg", "<?xml version=\"1.0\"?><svg/>"), Kind::Other);
        assert_eq!(kind("howto", "write <?php first"), Kind::Script);
    }

    #[test]
    fn what_is_let_off_hides_nothing_else() {
        for s in [
            "<?php eval(getenv('HTTP_X'));",
            "<?php $c = $_POST['c']; new $c($_POST['a']);",
            "<?php $c = $_POST['c']; $c();",
            "<?php $f = fn($x) => system($_GET['c']); $f(1);",
            "<?php $f = [fn($x) => $x, $_GET['c']]; system($f[1]);",
            "<?php $a = array_map(fn($x) => $x, $_GET); eval($a[1]);",
        ] {
            assert_eq!(kind("a.php", s), Kind::Orders, "{}", s);
        }
    }

    #[test]
    fn scripts_that_do_nothing() {
        for s in [
            "<?php\nheader( $_SERVER['SERVER_PROTOCOL'] . ' 404 Not Found' );\nheader( 'Status: 404 Not Found' );\n",
            "<?php\n// Silence is golden.\n",
            "<?php /* nothing */ ?>",
            "<?php exit;",
            "<?php exit('Access denied'); __halt_compiler(); ?>{\"a\": \"<?php system($x)\"}",
            "<?php die(); ?>a cached page about <?php echo $x; ?>",
            "<?php return array('a' => 1);",
            "<?php return ['name' => 'value'];",
            "<?php defined('ABSPATH') || exit;",
            "<?php if (!defined('ABSPATH')) { exit; }",
            "<?php\nheader('Expires: Mon');\nheader('Last-Modified: '.gmdate('D, d M Y H:i:s').' GMT');\nheader('Location: ../');\nexit;",
            "",
            "just text",
        ] {
            assert_eq!(kind("index.php", s), Kind::Idle, "{}", s);
        }
        for s in [
            "<?php echo 1;",
            "<?php ('sys'.'tem')('id');",
            "<?php return include 'x.jpg';",
            "<?php exit(`id`);",
            "<?php if (1) ('id')();",
            "<?= 1 ?>",
            "<?php header($_SERVER['HTTP_X']);",
            "<?php header($_SERVER);",
        ] {
            assert_eq!(kind("index.php", s), Kind::Script, "{}", s);
        }
    }

    #[test]
    fn code_behind_a_picture() {
        let mut jpg = b"\xff\xd8\xff\xe0".to_vec();
        // (Bytes that look random, with quotes, brackets and tags in them.)
        let mut x = 7u32;
        for _ in 0..90_000 {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            jpg.push((x >> 16) as u8);
        }
        let judged = |b: &[u8]| judge("photo.jpg", &bytes(b)).kind;
        assert_eq!(judged(&jpg), Kind::Other);
        assert_eq!(judged(&jpg[..9000]), Kind::Other);
        for code in [&b"<?php system($_GET['c']); ?>"[..], b"<? eval($_POST[1]);"] {
            for len in [4, 5000, 9000, 60_000, 90_000] {
                let mut b = jpg[..len].to_vec();
                b.extend(code);
                assert_eq!(judged(&b), Kind::Orders, "{} after {}", code.len(), len);
            }
        }
        let mut long = b"<?php\nfunction two() { return true; }\n".to_vec();
        long.extend("// a longer theme file, as they're\n".repeat(200).bytes());
        long.extend(b"system($_GET['c']);\n");
        assert_eq!(judge("functions.php", &bytes(&long)).kind, Kind::Orders);
        let mut longer = b"<?php\nfunction two() { return true; }\n".to_vec();
        longer.extend("$a = 'a longer theme file';\n".repeat(4000).bytes());
        assert_eq!(judge("functions.php", &bytes(&longer)).kind, Kind::Script);
        longer.extend(b"system($_GET['c']);\n");
        assert_eq!(judge("functions.php", &bytes(&longer)).kind, Kind::Orders);
        // Packed files have small scripts in them as they are.
        let mut zip = b"PK\x03\x04index.php".to_vec();
        zip.extend(b"<?php // Silence is golden.");
        assert_eq!(judge("backup.zip", &bytes(&zip)).kind, Kind::Other);
    }

    #[test]
    fn settings_that_make_something_run() {
        let ht = |s: &str| kind(".htaccess", s) == Kind::Orders;
        for s in [
            "AddType application/x-httpd-php .jpg",
            "  addhandler php8-script .txt .php",
            "AddType application/x-httpd-php \\\n .jpg",
            "SetHandler application/x-httpd-php",
            "<FilesMatch \"\\.(jpg|png)$\">\nSetHandler application/x-httpd-php\n</FilesMatch>",
            "<Files \"logo\">\nForceType application/x-httpd-php\n</Files>",
            "php_value auto_prepend_file /var/www/html/uploads/photo.jpg",
            "Options +ExecCGI\nAddHandler cgi-script .cgi",
            "AddHandler cgi-script .txt",
            "Options -ExecCGI\nOptions +ExecCGI\nAddHandler cgi-script .txt",
            "Options -ExecCGI\n<Files x.txt>\nOptions All\n</Files>\nAddHandler cgi-script .txt",
            "Options -ExecCGI\nAddHandler application/x-httpd-php .txt",
            "php_flag engine on",
            "AddHandler server-parsed .html",
        ] {
            assert!(ht(s), "{}", s);
        }
        for s in [
            "deny from all",
            "Require all denied\nOptions -Indexes -ExecCGI -Includes -MultiViews\n",
            // Magento's, for a folder with pictures.
            "AddHandler cgi-script .php .pl .py .jsp .asp .htm .shtml .sh .cgi\nOptions -ExecCGI\n",
            "# BEGIN WordPress\nRewriteEngine On\nRewriteRule ^index\\.php$ - [L]\n",
            "# AddType application/x-httpd-php .jpg",
            "AddType image/webp .webp",
            "php_flag engine off",
            "php_value upload_max_filesize 64M",
            // As hosting panels write it: PHP files are PHP files.
            "AddHandler application/x-httpd-ea-php81 .php .php8 .phtml",
            "<FilesMatch \"\\.(php|phtml)$\">\nSetHandler \"proxy:unix:/run/php/a.sock|fcgi://localhost\"\n</FilesMatch>",
            "<Files *>\nSetHandler none\n</Files>",
        ] {
            assert!(!ht(s), "{}", s);
        }
        let ini = |s: &str| kind(".user.ini", s) == Kind::Orders;
        assert!(ini("auto_prepend_file=uploads/pic.jpg"));
        assert!(ini("; x\nauto_append_file = \"x.jpg\""));
        assert!(!ini("auto_prepend_file =\nmemory_limit = 256M"));
    }

    #[test]
    fn loops_without_end() {
        let begun = std::time::Instant::now();
        let many = format!("<?php {}", "foreach($a as $b,".repeat(4000));
        judge("a.php", &bytes(many.as_bytes()));
        assert!(begun.elapsed().as_secs() < 5);
    }

    #[test]
    fn what_is_shown_of_it() {
        let c = judge(
            "a.php",
            &bytes(b"<?php\n$pw = 'made-up-password';\n$k = 'made-up-key-0123456789'; /* note */ system( $_GET['c'] . 'x'); $a = \"made-up {$b} secret\";\n$z = 'made-up-too-long';"),
        );
        assert_eq!(
            c.orders[0].line,
            "$k = '***'; system( $_GET['c'] . 'x'); $a = \"made-up {$b} secret\";"
                .replace("{$b}", "$b")
        );
        let long = format!(
            "<?php $a = [{}]; eval($_POST['x']); {}",
            "1, ".repeat(500),
            "$b = 2; ".repeat(100)
        );
        let c = judge("a.php", &bytes(long.as_bytes()));
        let line = &c.orders[0].line;
        assert!(line.contains("eval($_POST['x'])"), "{}", line);
        assert!(line.chars().count() <= SHOWN);
        let sh = judge(
            "st.sh",
            &bytes(b"#!/bin/sh\nT=\"made-up-token-0123\" eval \"$QUERY_STRING\"\n"),
        );
        assert_eq!(sh.orders[0].line, "T=\"***\" eval \"***\"");
        // The same line is the same, wherever it moves.
        let mark = |s: &str| judge("a.php", &bytes(s.as_bytes())).orders[0].mark.clone();
        assert_eq!(
            mark("<?php\nsystem($_GET[1]);"),
            mark("<?php\n\n\nsystem($_GET[1]);")
        );
        assert_ne!(
            mark("<?php\nsystem($_GET[1]);"),
            mark("<?php\neval($_GET[1]);")
        );
    }

    #[test]
    fn anything_can_be_read() {
        // Whatever stands in a file, reading it ends, and soon.
        let pieces = [
            "<?php ",
            "?>",
            "'",
            "\"",
            "`",
            "$a",
            "$_GET",
            "[",
            "]",
            "(",
            ")",
            "{",
            "}",
            "{$",
            "${",
            "<<<X\n",
            "\nX",
            "function ",
            "f",
            "=",
            ".=",
            ";",
            ",",
            "/*",
            "*/",
            "//",
            "#[",
            "\\",
            "eval",
            "foreach",
            " as ",
            "->",
            "::",
            "global ",
            "return ",
            "\u{e9}",
            "\n",
            "<?",
            "0x",
            "if",
            "new ",
            "extract",
            "list",
        ];
        let mut x = 1u32;
        for _ in 0..3000 {
            let mut s = String::from("<?php ");
            for _ in 0..60 {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                s.push_str(pieces[(x >> 16) as usize % pieces.len()]);
            }
            let _ = judge("a.php", &bytes(s.as_bytes()));
        }
        // Nor does a file that is made for it take long.
        for (name, start, s) in [
            ("a.php", "<?php ", "("),
            ("a.php", "<?php ", "["),
            ("a.php", "<?php ", "{"),
            ("a.php", "<?php ", "$a["),
            ("a.php", "<?php ", "\"{$a"),
            ("a.php", "<?php ", "f("),
            ("a.php", "<?php ", "$a="),
            ("a.php", "<?php ", "$a=$b."),
            ("a.php", "<?php ", "eval("),
            ("a.php", "<?php ", "eval($a."),
            ("a.php", "<?php ", "include "),
            ("a.php", "<?php ", "function f(){"),
            ("a.php", "<?php ", "function f($a){f($_GET[1]);}"),
            ("a.php", "<?php ", "\"$a"),
            ("a.php", "<?php ", "<<<X\n"),
            ("a.php", "<?php ", "$a->b"),
            ("a.sh", "#!/bin/sh\n", "QUERY_STRING eval "),
            ("a.jsp", "", "exec(getParameter("),
            ("a.jpg", "", "<?"),
            (".htaccess", "", "<Files a>\n"),
        ] {
            let from = std::time::Instant::now();
            let long = format!("{}{}", start, s.repeat(HEAD / s.len()));
            let _ = judge(name, &bytes(long.as_bytes()));
            assert!(
                from.elapsed().as_secs() < 3,
                "{} took {:?}",
                s,
                from.elapsed()
            );
        }
    }
}
