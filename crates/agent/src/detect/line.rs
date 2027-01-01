//! A line that a shell was given: its commands, with its quotes, and what it
//! does with the network.

use super::extended::code::{self, Given};
use super::extended::commands::{assigns, base, Cmd};
use super::procs::{is_shell, norm_name};
use super::shells;
use std::ops::Range;

/// A word without its quotes.
#[derive(Default, Clone, Debug)]
pub(super) struct Word {
    pub(super) text: String,
    /// The shell still puts something else in its place.
    pub(super) open: bool,
    /// A backslash stands in the middle of it.
    pub(super) slash: bool,
    /// It is a redirection, or begins with one.
    redirects: bool,
    any: bool,
}

#[derive(Default, Clone, Debug)]
pub(super) struct Simple {
    /// As in `Cmd`; ")" after a group.
    pub(super) after: &'static str,
    pub(super) words: Vec<Word>,
    pub(super) left: bool,
    /// A `)` ends the shell that it ran in.
    last: bool,
    /// What it prints is the next command: `$(cat x)`, and not `a=$(cat x)`.
    runs: bool,
    /// What stands in quotes in it, in characters of the line.
    quoted: Vec<Range<usize>>,
}

pub(super) const MOST_COMMANDS: usize = 32;

/// The commands of a line that a shell was given.
pub(super) fn split(line: &str) -> Vec<Simple> {
    let mut out = commands(line, MOST_COMMANDS);
    out.truncate(MOST_COMMANDS + 1);
    out
}

fn commands(line: &str, most: usize) -> Vec<Simple> {
    let mut out = Vec::new();
    for s in parts(line, most) {
        // `eval 'id; uname'`
        let eval = s.words.first().is_some_and(|w| w.text == "eval");
        let rest = s.words.iter().skip(1).map(|w| w.text.as_str());
        let rest = rest.collect::<Vec<_>>().join(" ");
        match eval && !rest.is_empty() {
            true => out.extend(parts(&rest, most)),
            false => out.push(s),
        }
    }
    out
}

fn parts(line: &str, most: usize) -> Vec<Simple> {
    let mut out = pieces(line, most);
    // `{ id; }`
    for s in &mut out {
        let brackets = s.words.iter().take_while(|w| w.text == "{").count();
        s.words.drain(..brackets);
    }
    out.retain(|s| !s.words.is_empty());
    out
}

/// (`commands_of` does not know quotes: made for configuration files, it would
/// take the `|` in `ffmpeg -i "concat:/tmp/a.ts|/tmp/b.ts"` for a pipe.)
fn pieces(line: &str, most: usize) -> Vec<Simple> {
    fn end(out: &mut [Simple], w: &mut Word) {
        let w = std::mem::take(w);
        if let Some(s) = out.last_mut().filter(|_| w.any) {
            s.words.push(w);
        }
    }
    let c: Vec<char> = line.chars().take(shells::MAX_COMMAND).collect();
    let mut out = vec![Simple::default()];
    let mut w = Word::default();
    let mut quote: Option<char> = None;
    // Where the text in the quotes begins.
    let mut from = 0;
    // What was open around `$(`, "`" and `(`: inside, quotes begin anew.
    let mut around: Vec<(char, Option<char>)> = Vec::new();
    let mut i = 0;
    while i < c.len() && out.len() <= most {
        let n = c.get(i + 1).copied().unwrap_or(' ');
        let mut sep: Option<(&'static str, usize)> = None;
        let before = quote;
        match (quote, c[i]) {
            (Some(q), x) if x == q => quote = None,
            (Some('\''), x) => w.text.push(x),
            // `$((1+2))` runs nothing.
            (_, '$') if n == '(' && c.get(i + 2) == Some(&'(') => {
                while i < c.len() && !(c[i] == ')' && c.get(i + 1) == Some(&')')) {
                    w.text.push(c[i]);
                    i += 1;
                }
                w.text.push_str("))");
                w.any = true;
                i += 1;
            }
            (_, '$') if n == '(' => {
                around.push(('(', quote.take()));
                sep = Some(("$(", 2));
            }
            (_, '`') => match around.pop() {
                Some(('`', q)) => {
                    quote = q;
                    sep = Some((")", 1));
                }
                other => {
                    around.extend(other);
                    around.push(('`', quote.take()));
                    sep = Some(("`", 1));
                }
            },
            (Some(_), '\\') if matches!(n, '"' | '\\' | '$' | '`') => {
                w.text.push(n);
                i += 1;
            }
            (Some(_), x) => w.text.push(x),
            (None, q @ ('\'' | '"')) => {
                quote = Some(q);
                w.any = true;
            }
            (None, '\\') => {
                if n != '\n' {
                    w.slash |= w.any && n.is_ascii_alphanumeric();
                    w.text.push(n);
                    w.any = true;
                }
                i += 1;
            }
            (None, '<' | '>') if n == '(' => {
                around.push(('(', None));
                sep = Some(("<(", 2));
            }
            (None, '(') => {
                around.push(('(', None));
                sep = Some((";", 1));
            }
            (None, ')') => {
                match around.pop() {
                    Some((_, q)) => quote = q,
                    // `case $f in /srv/*) echo x;; esac`: a pattern.
                    None => {
                        w = Word::default();
                        out.last_mut().into_iter().for_each(|s| s.words.clear());
                    }
                }
                sep = Some((")", 1));
            }
            (None, '&') if n == '&' => sep = Some((";", 2)),
            (None, '|') if n == '|' => sep = Some((";", 2)),
            // `2>&1`, `&>file`
            (None, '&') if n == '>' || w.text.ends_with(['>', '<']) => {
                if !w.text.ends_with(['>', '<']) {
                    end(&mut out, &mut w);
                }
                w.text.push('&');
                w.any = true;
            }
            (None, '&') => sep = Some(("&", 1)),
            (None, '|') => sep = Some(("|", if n == '&' { 2 } else { 1 })),
            (None, ';' | '\n') => sep = Some((";", 1)),
            (None, x) if x.is_whitespace() => end(&mut out, &mut w),
            (None, '#') if !w.any => {
                while i < c.len() && c[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            (None, x @ ('<' | '>')) => {
                // `cat<x` are two words, `2>x` and `{fd}<>x` one.
                let own = match w.redirects {
                    true => w.text.ends_with(['<', '>', '&']),
                    false => {
                        w.text == "&"
                            || w.text.bytes().all(|b| b.is_ascii_digit())
                            || w.text.starts_with('{') && w.text.ends_with('}')
                    }
                };
                if !own {
                    end(&mut out, &mut w);
                }
                w.text.push(x);
                w.any = true;
                w.redirects = true;
            }
            (None, x) => {
                w.open |= matches!(x, '?' | '*' | '[' | '{' | '$');
                w.text.push(x);
                w.any = true;
            }
        }
        if before.is_some() && quote.is_none() {
            out.last_mut()
                .into_iter()
                .for_each(|s| s.quoted.push(from..i));
        }
        if let Some((after, len)) = sep {
            // (`"$(curl ...)"`: nothing stands before it in its quotes.)
            let substitutes = matches!(after, "$(" | "`");
            w.any &= !(w.text.is_empty() && substitutes);
            // (`a=$(cat x)`: what it prints is a part of that word.)
            let mut runs = substitutes && !w.any;
            end(&mut out, &mut w);
            if let Some(last) = out.last_mut() {
                last.left = after == "&";
                last.last = after == ")";
                let words = last.words.iter().map(|w| w.text.as_str()).collect();
                runs &= Cmd::of(words).program().is_none();
            }
            out.push(Simple {
                after,
                runs,
                ..Default::default()
            });
            i += len;
            from = i;
            continue;
        }
        if before.is_none() && quote.is_some() {
            from = i + 1;
        }
        i += 1;
    }
    end(&mut out, &mut w);
    out
}

/// A redirection: the descriptor, its sign and what follows in the same word.
fn redirection(w: &str) -> Option<(&str, &str, &str)> {
    let fd = match w.starts_with('{') {
        true => w.find('}')? + 1,
        false => w.find(|c: char| !c.is_ascii_digit())?,
    };
    let (fd, rest) = w.split_at(fd);
    let sign = rest.find(|c| !matches!(c, '<' | '>' | '&'));
    let (sign, to) = rest.split_at(sign.unwrap_or(rest.len()));
    sign.contains(['<', '>']).then_some((fd, sign, to))
}

/// The words without redirections, and what is read through one.
pub(super) fn without_redirections<'a>(words: &[&'a str]) -> (Vec<&'a str>, Vec<&'a str>) {
    let (mut out, mut read) = (Vec::new(), Vec::new());
    let mut it = words.iter().copied();
    while let Some(w) = it.next() {
        let Some((_, sign, file)) = redirection(w) else {
            out.push(w);
            continue;
        };
        let file = Some(file).filter(|f| !f.is_empty()).or_else(|| it.next());
        read.extend(file.filter(|_| sign.starts_with('<')));
    }
    (out, read)
}

/// What stands after `-c` where a line starts another shell.
pub(super) fn inner(words: &[&str]) -> Option<String> {
    let cmd = Cmd::of(words.to_vec());
    let (p, args) = cmd.program()?;
    let shell = is_shell(&norm_name(base(p))) || matches!(base(p), "su" | "runuser");
    let c = |a: &&str| a.starts_with('-') && !a.starts_with("--") && a.ends_with('c');
    let at = args.iter().position(c).filter(|_| shell)?;
    args.get(at + 1).map(|l| l.to_string())
}

/// The line in the command line of a shell, which has lost its own quotes:
/// `bash -lc LINE`. `None`: it runs a script, and the rest is for that.
pub(super) fn of_shell(cmdline: &str) -> Option<&str> {
    let (_, rest) = cmdline.trim_start().split_once(' ')?;
    let args: Vec<&str> = rest.split_whitespace().collect();
    let behind = |w: &str| &rest[w.as_ptr() as usize - rest.as_ptr() as usize + w.len()..];
    match code::shell(&args) {
        Given::Code(_) => {
            let c = |a: &&&str| a.starts_with('-') && !a.starts_with("--") && a.contains('c');
            let line = behind(args.iter().find(c)?).trim_start();
            Some(line.strip_prefix("-- ").unwrap_or(line))
        }
        // `bash -i >& /dev/tcp/...`, from a program that knows no redirections
        Given::Script(s) if redirection(s).is_none() && s != "&" => None,
        Given::Nothing => None,
        _ => Some(cmdline),
    }
}

/// The line with `_` for what stands in quotes, except where a shell is given
/// it: `echo 'x | sh' | wc -c` runs no second shell.
pub(super) fn without_text(line: &str) -> String {
    let mut hide: Vec<Range<usize>> = Vec::new();
    for s in pieces(line, usize::MAX) {
        let shell = |w: &Word| w.text == "eval" || is_shell(&norm_name(base(&w.text)));
        if !s.words.iter().any(shell) {
            hide.extend(s.quoted);
        }
    }
    let mut hide = hide.into_iter().peekable();
    let mut out = String::with_capacity(line.len());
    for (i, c) in line.chars().enumerate() {
        while hide.next_if(|r| r.end <= i).is_some() {}
        let hidden = hide.peek().is_some_and(|r| r.start <= i);
        out.push(if hidden { '_' } else { c });
    }
    out
}

/// The programs of a line with their arguments, and whether what each prints
/// goes to a shell.
pub(super) fn programs(line: &str) -> Vec<(String, Vec<String>, bool)> {
    let all = commands(line, usize::MAX);
    let all: Vec<Part> = all.iter().map(Part::of).collect();
    let mut out = Vec::new();
    for (i, c) in all.iter().enumerate() {
        let cmd = Cmd::of(c.words.clone());
        if let Some((p, args)) = cmd.program() {
            let sent_on = sent_on(&all[i + 1..]);
            let args = args.iter().map(|a| a.to_string()).collect();
            out.push((norm_name(base(p)), args, sent_on));
        }
    }
    out
}

// ---------------------------------------------------------------- the network

/// What a line does with the sockets of the shell itself
/// (`/dev/tcp/HOST/PORT`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Sockets {
    /// Nothing. Or it only sees whether a port answers, or asks a service of
    /// this host something, as images without curl do to see whether they are
    /// well.
    Harmless,
    /// It opens a connection to another machine and leaves it open. What for
    /// is not in the line.
    Opens,
    /// It sends something to another machine, or reads what that sends.
    Talks,
    /// It runs what comes from there. Also from this host: a tunnel may lead
    /// on.
    Runs,
}

/// Is a shell at the end of the pipe? `after`: what stands behind a command.
fn sent_on(after: &[Part]) -> bool {
    after.iter().take_while(|c| c.after == "|").any(Part::runs)
}

const DEVICES: [&str; 2] = ["/dev/tcp/", "/dev/udp/"];

/// So many lines within a line.
const DEEP: u32 = 4;

pub(super) fn sockets(line: &str) -> Sockets {
    sockets_in(line, DEEP)
}

fn sockets_in(line: &str, deep: u32) -> Sockets {
    if deep == 0 || !DEVICES.iter().any(|d| line.contains(d)) {
        return Sockets::Harmless;
    }
    let all = commands(line, usize::MAX);
    let all: Vec<Part> = all.iter().map(Part::of).collect();
    let mut worst = Sockets::Harmless;
    for (i, c) in all.iter().enumerate() {
        // `bash -c '...'`, `echo '...' | sh`, `sh <<< '...'`
        let sent = sent_on(&all[i + 1..]);
        let here = c.to.iter().filter(|r| r.sign == "<<<" && c.runs());
        let lines = inner(&c.words)
            .into_iter()
            .chain(c.says().filter(|_| sent))
            .chain(here.map(|r| r.to.to_string()));
        for l in lines {
            worst = worst.max(sockets_in(&l, deep - 1));
        }
        for r in &c.to {
            if let Some(host) = host(r.to) {
                // (The end of a shell in the line closes it: `timeout 1 bash
                // -c 'exec 3<>/dev/tcp/db/5432'` asks for the port.)
                let found = one_socket(&all, i, r, host);
                worst = worst.max(match found == Sockets::Opens && deep < DEEP {
                    true => Sockets::Harmless,
                    false => found,
                });
            }
        }
        // `. /dev/tcp/192.0.2.1/443`, `a=/dev/tcp/192.0.2.1/443; sh <$a`
        let named = |w: &&str| DEVICES.iter().any(|d| w.starts_with(d));
        let kept = |w: &&str| assigns(w) && DEVICES.iter().any(|d| w.contains(d));
        if c.words.iter().any(named) && c.runs()
            || c.words.iter().any(kept) && all.iter().any(Part::runs)
        {
            worst = Sockets::Runs;
        }
    }
    worst
}

/// `r`: the redirection of the command `i` that opens it.
fn one_socket(all: &[Part], i: usize, r: &Redirection, host: &str) -> Sockets {
    let c = &all[i];
    // What has it: the command, all after `exec 3<>...`, or the group before
    // `} 3<>...`.
    let (has, from) = match () {
        _ if c.ends_group() => (0..i, 0),
        _ if c.is_exec() => (i + 1..all.len(), i + 1),
        _ => (i..i + 1, i - usize::from(c.substituted() && i > 0)),
    };
    let only = has.len() == 1 && has.start == i;
    let harmless = |j: usize| match all[j].ends_group() {
        true => all[from.min(j)..j].iter().all(Part::harmless),
        false => all[j].harmless(),
    };
    let closed = || {
        let close = |c: &Redirection| c.fd == r.fd && c.to == "-";
        all[i..].iter().any(|c| c.last || c.to.iter().any(close))
    };
    if has
        .into_iter()
        .all(|j| !(only || all[j].uses(r)) || harmless(j))
    {
        match c.is_exec() && !this_host(host) && !closed() {
            true => Sockets::Opens,
            false => Sockets::Harmless,
        }
    } else if all[from..].iter().any(Part::runs) {
        Sockets::Runs
    } else if this_host(host) {
        Sockets::Harmless
    } else {
        Sockets::Talks
    }
}

/// The host in `/dev/tcp/HOST/PORT`.
fn host(to: &str) -> Option<&str> {
    let rest = DEVICES.iter().find_map(|d| to.strip_prefix(d))?;
    Some(rest.split('/').next().unwrap_or(""))
}

/// (`127.example.org` is a name like others.)
fn this_host(host: &str) -> bool {
    let number = |h: &str| h.parse::<std::net::IpAddr>();
    host.eq_ignore_ascii_case("localhost")
        || number(host).is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
}

struct Redirection<'a> {
    fd: &'a str,
    sign: &'a str,
    to: &'a str,
}

/// A command and its redirections apart.
struct Part<'a> {
    after: &'static str,
    last: bool,
    prints_command: bool,
    words: Vec<&'a str>,
    to: Vec<Redirection<'a>>,
}

impl<'a> Part<'a> {
    fn of(s: &'a Simple) -> Part<'a> {
        let (mut words, mut to) = (Vec::new(), Vec::new());
        let mut it = s.words.iter();
        while let Some(w) = it.next() {
            let Some((fd, sign, file)) = redirection(&w.text).filter(|_| w.redirects) else {
                words.push(w.text.as_str());
                continue;
            };
            let next = || it.next().map_or("", |w| w.text.as_str());
            let file = Some(file).filter(|f| !f.is_empty()).unwrap_or_else(next);
            let fd = match fd {
                "" if sign.starts_with('<') => "0",
                "" => "1",
                fd => fd,
            };
            to.push(Redirection { fd, sign, to: file });
        }
        Part {
            after: s.after,
            last: s.last,
            prints_command: s.runs,
            words,
            to,
        }
    }

    fn substituted(&self) -> bool {
        matches!(self.after, "$(" | "`" | "<(")
    }

    fn ends_group(&self) -> bool {
        let end = ["}", "done", "fi", "esac"];
        match self.words.first() {
            Some(w) => end.contains(w),
            None => self.after == ")",
        }
    }

    fn is_exec(&self) -> bool {
        self.words.contains(&"exec") && Cmd::of(self.words.clone()).program().is_none()
    }

    /// Does it use the descriptor that `opened` has opened?
    fn uses(&self, opened: &Redirection) -> bool {
        let fd = opened.fd;
        if matches!(fd, "0" | "1" | "2") {
            return true;
        }
        // (`3>&-` closes it.)
        let same = |to: &str| match fd.starts_with('{') {
            true => to.starts_with('$'),
            false => to.trim_end_matches('-') == fd,
        };
        let path = |w: &str| w.rsplit_once("/fd/").is_some_and(|(_, n)| same(n));
        self.to
            .iter()
            .any(|r| r.sign.ends_with('&') && same(r.to) || path(r.to))
            || self.words.windows(2).any(|w| w[0] == "-u" && same(w[1]))
            || self
                .words
                .iter()
                .any(|w| path(w) || w.strip_prefix("-u").is_some_and(same))
    }

    /// The text that it only says.
    fn says(&self) -> Option<String> {
        let cmd = Cmd::of(self.words.clone());
        let (p, args) = cmd.program()?;
        matches!(base(p), "echo" | "printf").then(|| args.join(" "))
    }

    /// Is this nothing to send, and nothing to read? To open a socket for it
    /// only shows whether the port answers.
    fn harmless(&self) -> bool {
        let cmd = Cmd::of(self.words.clone());
        let Some((p, args)) = cmd.program() else {
            return !self.prints_command;
        };
        match base(p) {
            "echo" | "printf" => !args.iter().any(|a| a.contains(['$', '`'])),
            ":" | "true" | "false" | "exit" | "sleep" | "break" | "return" | "test" | "["
            | "[[" => true,
            "cat" => match args {
                [] => self.to.iter().any(|r| (r.fd, r.to) == ("0", "/dev/null")),
                files => files.iter().all(|f| *f == "/dev/null"),
            },
            _ => false,
        }
    }

    /// Does it run what it is sent, or what has been read?
    fn runs(&self) -> bool {
        if self.prints_command || self.words.first() == Some(&"eval") {
            return true;
        }
        let cmd = Cmd::of(self.words.clone());
        let Some((p, args)) = cmd.program() else {
            return false;
        };
        let name = norm_name(base(p));
        let device = |f: &str| f.starts_with("/dev/");
        match name.as_str() {
            "." | "source" => args.first().is_none_or(|f| device(f)),
            "xargs" => args.iter().any(|a| {
                is_shell(base(a)) || a.starts_with("{}") || matches!(base(a), "env" | "sudo")
            }),
            _ if is_shell(&name) => match code::shell(args) {
                Given::Script(f) => device(f),
                Given::Nothing => false,
                _ => true,
            },
            // `while read l; do $l; done`
            _ => {
                p.starts_with('$')
                    || code::given(&name, args).is_some_and(|(g, _)| g == Given::Input)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::extended::anything;

    #[test]
    fn what_stands_in_quotes_is_hidden_unless_a_shell_gets_it() {
        for (line, want) in [
            ("echo 'a | sh' | wc", "echo '______' | wc"),
            ("x \"é$(id)b\" y", "x \"_$(id)_\" y"),
            ("sh -c 'a | sh'; x 'b'", "sh -c 'a | sh'; x '_'"),
            ("eval 'a | sh'", "eval 'a | sh'"),
            ("echo 'never ends", "echo 'never ends"),
            ("a '' b", "a '' b"),
        ] {
            assert_eq!(without_text(line), want, "{}", line);
        }
    }

    #[test]
    fn the_line_of_a_shell() {
        for (line, want) in [
            ("sh -c id; id", Some("id; id")),
            ("bash -lc id", Some("id")),
            ("sh -c -- id", Some("id")),
            ("bash -eo pipefail -c id", Some("id")),
            ("bash /srv/x.sh -c id", None),
            ("bash --version", None),
            ("bash -i", Some("bash -i")),
            ("bash", None),
        ] {
            assert_eq!(of_shell(line), want, "{}", line);
        }
    }

    /// Anybody can start a program with such a line.
    #[test]
    fn any_line_is_read_in_time() {
        let all = |l: &str| {
            sockets(l);
            without_text(l);
            programs(l);
            of_shell(l);
        };
        anything::texts(include_str!("line.rs"), |_, t| all(t));
        for part in [
            "3<>/dev/tcp/",
            "exec 3<>/dev/tcp/a;",
            "$(",
            "{}>",
            "'",
            "}</dev/tcp/a;",
        ] {
            let began = std::time::Instant::now();
            all(&part.repeat(4096));
            let took = began.elapsed();
            assert!(
                took < std::time::Duration::from_secs(2),
                "{}: {:?}",
                part,
                took
            );
        }
    }
}
