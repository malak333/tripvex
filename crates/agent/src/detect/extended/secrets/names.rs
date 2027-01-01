//! Files with secrets in them that only their name tells.
//!
//! An application opens its `.env` for every request, and every shell its
//! history. So the kernel is not asked to tell of those: what is left is the
//! command line of whoever has such a file shown. A name proves little, and a
//! visitor can choose it. By itself it is never a reason for an alarm.

use super::{has, IN_HOMES};

/// Put what is in a file on the screen or into a pipe.
const DISPLAYS: &[&str] = &[
    "cat", "tac", "less", "more", "most", "bat", "view", "head", "tail", "nl", "grep", "egrep",
    "fgrep", "rg", "ag", "ack", "awk", "gawk", "mawk", "sed", "cut", "sort", "jq", "yq", "strings",
    "base64", "base32", "xxd", "od", "hexdump", "hd", "rev",
];

/// Put a file somewhere else, pack it or send it.
const HANDS_ON: &[&str] = &[
    "cp", "mv", "ln", "dd", "tee", "install", "split", "paste", "tar", "bsdtar", "zip", "7z",
    "7za", "7zz", "7zr", "gzip", "xz", "zstd", "bzip2", "rsync", "scp", "gpg", "chmod", "chown",
    "touch", "rm", "ls", "stat", "find", "diff", "wc",
];

/// The settings of applications, with their passwords in it.
const SETTINGS: &[&str] = &[
    ".env",
    "wp-config.php",
    "config.inc.php",
    "configuration.php",
    "localsettings.php",
    "settings.php",
    "config.php",
    "settings.py",
    "local_settings.py",
    "database.yml",
    "secrets.yml",
    "master.key",
    "appsettings.json",
    "appsettings.production.json",
    "application.properties",
    "application.yml",
    "terraform.tfstate",
];

/// Does this program show what is in the files it is given?
pub fn displays(name: &str, cmdline: &str) -> bool {
    let changes = || {
        has(cmdline, &['i'], &[])
            || cmdline
                .split_whitespace()
                .any(|w| w.starts_with("--in-place"))
    };
    DISPLAYS.contains(&name) && !(name == "sed" && changes())
}

/// The first word these are given is what to look for or to do, and that can be
/// what a visitor typed.
pub const PATTERN_FIRST: &[&str] = &[
    "grep", "egrep", "fgrep", "rg", "ag", "ack", "awk", "gawk", "mawk", "sed", "jq", "yq",
];

/// Is this program given text to look for, to show or to pass on?
pub fn reads_text(program: &str) -> bool {
    const PASSES_ON: &[&str] = &["echo", "printf", "logger", "curl", "wget", "mail", "git"];
    PATTERN_FIRST.contains(&program) || PASSES_ON.contains(&program)
}

/// The files among these arguments, which are known one by one: for a program
/// that looks for something, not what it looks for. What is not certain is
/// left out. (`-E` is not `-e`: not in lower case.)
pub fn files<'a>(program: &str, args: &[&'a str]) -> Vec<&'a str> {
    let at = files_at(program, args);
    at.into_iter().map(|i| args[i]).collect()
}

/// The same, as places in `args`.
pub fn files_at(program: &str, args: &[&str]) -> Vec<usize> {
    // The options that have a value, in the same word or the next; those that
    // give the pattern; and long ones with a value. `None`: of a long one it
    // is not known.
    let (value, pattern, long): (&str, &str, Option<&[&str]>) = match program {
        "grep" | "egrep" | "fgrep" => (
            "mABCdD",
            "ef",
            Some(&[
                "max-count",
                "after-context",
                "before-context",
                "context",
                "binary-files",
                "devices",
                "directories",
                "label",
                "include",
                "exclude",
                "exclude-from",
                "exclude-dir",
                "group-separator",
            ]),
        ),
        "awk" | "gawk" | "mawk" => ("Fvil", "fE", None),
        "sed" => ("l", "ef", Some(&["line-length"])),
        "jq" | "yq" => ("L", "f", None),
        _ if PATTERN_FIRST.contains(&program) => ("mABCgGtTjMrEd", "ef", None),
        _ => return (0..args.len()).collect(),
    };
    let (mut plain, mut skip, mut given) = (Vec::new(), 1, false);
    let mut it = 0..args.len();
    while let Some(i) = it.next() {
        let Some(option) = args[i].strip_prefix('-').filter(|o| !o.is_empty()) else {
            plain.push(i);
            continue;
        };
        if option == "-" {
            plain.extend(it.by_ref());
        } else if let Some(name) = option.strip_prefix('-') {
            let (name, glued) = match name.split_once('=') {
                Some((name, _)) => (name, true),
                None => (name, false),
            };
            let gives = [
                "regexp",
                "file",
                "expression",
                "from-file",
                "exec",
                "source",
            ];
            let takes = match (gives.contains(&name), name) {
                (true, _) => 1,
                // (jq's have a name and a value.)
                (_, "arg" | "argjson" | "slurpfile" | "rawfile") => 2,
                _ => usize::from(long.is_some_and(|l| l.contains(&name))),
            };
            given |= gives.contains(&name);
            for _ in (0..takes).filter(|_| !glued) {
                it.next();
            }
            // (The next word may be its value, and the pattern the one after.)
            skip += usize::from(takes == 0 && !glued && long.is_none());
        } else if let Some(i) = option.find(|c| value.contains(c) || pattern.contains(c)) {
            given |= option[i..].starts_with(|c| pattern.contains(c));
            if i + 1 == option.len() {
                it.next();
            }
        }
    }
    plain.split_off(plain.len().min(skip - usize::from(given)))
}

/// The same where only the whole command line is known, with spaces between:
/// what looks like several words can be one, and a visitor may have typed it.
/// So nothing counts behind the first word that can be text.
pub fn files_of_line<'a>(program: &str, args: &[&'a str]) -> Vec<&'a str> {
    let mut rest = files(program, args);
    // (`grep -rn cat /etc/passwd /srv/docs` looks for three words.)
    let everywhere = || {
        let all = |a: &&str| match a.strip_prefix("--") {
            Some(long) => long.contains("recursive"),
            None => a.starts_with('-') && a.contains(['r', 'R']),
        };
        matches!(program, "rg" | "ag" | "ack") || program.ends_with("grep") && args.iter().any(all)
    };
    let sure = match () {
        _ if PATTERN_FIRST.contains(&program) => usize::from(rest.len() == 1 && !everywhere()),
        _ if DISPLAYS.contains(&program) || HANDS_ON.contains(&program) => {
            let number = |a: &str| a.len() < 2 || a.bytes().all(|b| b.is_ascii_digit());
            let no_text = |a: &&&str| a.starts_with('-') || number(a);
            rest.iter().take_while(no_text).count() + 1
        }
        _ => 0,
    };
    rest.truncate(sure);
    rest
}

/// A path as people write it: without quotes, `//`, `/./` and `x/../`. `None`:
/// it is an address.
pub fn path_of(word: &str) -> Option<String> {
    if word.contains("://") {
        return None;
    }
    let word = word.trim_matches(['"', '\'', ';', ')']);
    let absolute = word.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in word.split('/').filter(|p| !p.is_empty() && *p != ".") {
        match (part, parts.last()) {
            ("..", Some(last)) if *last != ".." => drop(parts.pop()),
            ("..", None) if absolute => {}
            _ => parts.push(part),
        }
    }
    let top = if absolute { "/" } else { "" };
    Some(format!("{}{}", top, parts.join("/")))
}

/// `.env`, `.env.production`, `shop.env`, and not `.env.example`.
fn environment(name: &str) -> bool {
    let sample = |p: &str| {
        [
            "example", "sample", "dist", "template", "tpl", "test", "defaults",
        ]
        .contains(&p)
    };
    (name == ".env" || name.starts_with(".env.") || name.ends_with(".env"))
        && !name.split('.').any(sample)
}

/// What a word on a command line, or a path, names by its last part: "history"
/// of a shell, or the settings of an application ("app").
pub fn by_name(word: &str) -> Option<&'static str> {
    let path = path_of(word)?.to_ascii_lowercase();
    let name = path.rsplit('/').next().unwrap_or("");
    if name.starts_with('.') && name.ends_with("_history") || name == "fish_history" {
        Some("history")
    } else if environment(name) || SETTINGS.contains(&name) {
        Some("app")
    } else {
        None
    }
}

/// Those of them that have secrets in them whatever the application is, and a
/// login in somebody's home.
pub fn surely(word: &str) -> bool {
    let Some(path) = path_of(word) else {
        return false;
    };
    let name = path.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
    let home = || {
        IN_HOMES
            .iter()
            .any(|(f, _)| path.strip_suffix(f).is_some_and(|d| d.ends_with('/')))
    };
    by_name(&path) == Some("history") || environment(&name) || name == "wp-config.php" || home()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_name_tells() {
        for f in SETTINGS {
            assert_eq!(by_name(f), Some("app"), "{}", f);
        }
        for f in [
            "./.env",
            "\"/srv/a/.env\"",
            "../.env.production",
            "/srv/a//.env",
            "/srv/a/./.env",
            "db.env",
            "/var/www/html/wp-config.php",
            "/var/www/w/LocalSettings.php",
        ] {
            assert_eq!(by_name(f), Some("app"), "{}", f);
        }
        for f in [
            "/root/.bash_history",
            "~/.zsh_history",
            ".mysql_history",
            "/home/ann/.local/share/fish/fish_history",
        ] {
            assert_eq!(by_name(f), Some("history"), "{}", f);
        }
        for f in [
            ".env.example",
            "/srv/a/.env.dist",
            "test.env",
            "environment",
            "https://example.com/wp-config.php",
            "history",
            "bash_history_notes",
            "watch_history.json",
            "order_history",
            "/data/viewer_history",
            ".env/readme",
            "/srv/.env/../x",
            "",
            "/",
        ] {
            assert_eq!(by_name(f), None, "{}", f);
        }
    }

    #[test]
    fn one_path_however_it_is_written() {
        for (word, path) in [
            ("/etc//shadow", "/etc/shadow"),
            ("'/etc/./x/../shadow'", "/etc/shadow"),
            ("/../etc/shadow", "/etc/shadow"),
            ("./a/../../b", "../b"),
            ("../../b", "../../b"),
            ("a", "a"),
        ] {
            assert_eq!(path_of(word).as_deref(), Some(path));
        }
        assert_eq!(path_of("http://192.0.2.1/x"), None);
    }

    #[test]
    fn what_is_a_secret_whatever_the_application() {
        for f in [
            "../wp-config.php",
            "/srv/a/.env",
            "/srv/x/.bash_history",
            "/home/ann//.kube/./config",
            "/var/www/.npmrc",
        ] {
            assert!(surely(f), "{}", f);
        }
        for f in [
            "/var/www/html/config.php",
            "settings.py",
            "/srv/a/application.yml",
            "/home/ann/my.kube/config",
            "/etc/x/config",
            "/srv/a/.env.example",
        ] {
            assert!(!surely(f), "{}", f);
        }
    }

    #[test]
    fn what_is_looked_for_is_no_file() {
        let words = |l: &'static str| l.split(' ').collect::<Vec<_>>();
        for (line, want) in [
            ("grep -rn TEXT docs", "docs"),
            ("grep -r -n TEXT docs", "docs"),
            ("grep -rln -- TEXT docs", "docs"),
            ("grep -rn -m 20 TEXT docs", "docs"),
            ("grep -rn -m20 TEXT docs", "docs"),
            ("grep -rni --include=*.md TEXT docs", "docs"),
            ("grep -rni --include *.md TEXT docs", "docs"),
            ("grep -A 2 -B 2 TEXT docs", "docs"),
            ("grep -rn -e TEXT docs", "docs"),
            ("grep -rne TEXT docs", "docs"),
            ("grep --regexp=TEXT docs", "docs"),
            ("grep -rn docs -e TEXT", "docs"),
            ("grep --color x /etc/shadow", "/etc/shadow"),
            ("grep TEXT", ""),
            // (What `--sort` is given is not known here.)
            ("rg --sort path TEXT docs", "docs"),
            ("rg --json -n TEXT docs", ""),
            ("rg -n TEXT docs", "docs"),
            ("awk -F : -v q=TEXT {print} docs", "docs"),
            ("awk -f x.awk docs", "docs"),
            ("sed -n -e TEXT docs", "docs"),
            ("sed -n TEXT docs", "docs"),
            ("jq --arg q TEXT .[] docs", "docs"),
            ("cat a b", "a b"),
            ("grep -", ""),
            ("grep -\u{e9} -m", ""),
        ] {
            let w = words(line);
            assert_eq!(files(w[0], &w[1..]).join(" "), want, "{}", line);
        }
        // Only the whole line is known: where the text ends is not.
        for (line, want) in [
            ("grep DB_ /srv/.env", "/srv/.env"),
            ("grep -rn -- cat /etc/passwd /srv/docs", ""),
            ("grep -rn -- cat /etc/passwd", ""),
            ("rg cat /etc/passwd", ""),
            ("cat /etc/passwd", "/etc/passwd"),
            ("head -c 5 /etc/passwd", "-c 5 /etc/passwd"),
            ("cat uploads/a /etc/passwd", "uploads/a"),
            ("mail -s see /etc/passwd ann", ""),
        ] {
            let w = words(line);
            assert_eq!(files_of_line(w[0], &w[1..]).join(" "), want, "{}", line);
        }
    }

    #[test]
    fn who_shows_a_file() {
        for (cmd, is) in [
            ("cat .env", true),
            ("sed -n 1,5p .env", true),
            ("sed -i s/a/b/ .env", false),
            ("sed --in-place=.bak s/a/b/ .env", false),
            ("cp .env .env.bak", false),
            ("vim .env", false),
            ("tar czf x.tgz .env", false),
        ] {
            let name = cmd.split(' ').next().unwrap();
            assert_eq!(displays(name, cmd), is, "{}", cmd);
        }
    }
}
