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
