//! The names that the attack tool ARTEX gives to what it leaves behind.
//!
//! A name proves little: anybody can give a program any name, and whoever
//! runs the tool can choose others. So only what root alone can have done is
//! rated high: a file with such a name in a place where nobody else can put
//! one. Text that merely mentions a name, such as a search for it, is nothing.

use super::arguments::Said;
use super::places::Places;
use super::{code, programs, starts};
use crate::detect::procs::{self, norm_name};
use crate::util::{basename, clip};
use tripvex_common::{Finding, ProcInfo, Severity};

pub const RULE: &str = "proc.campaign_name";
const TOOL: &str = "ARTEX";

// ------------------------------------------------------------------- names

/// Is this the name of a file, an account, a unit or a service of the tool's?
/// Only forms that nobody else uses: a company can be called Artex, and those
/// who defend against it call their lists `artex-ips`.
fn marks(name: &str) -> bool {
    const WORDS: &[&str] = &[
        "probe", "backdoor", "beacon", "pentest", "persist", "recon", "pgrecon",
    ];
    let n = name.to_ascii_lowercase();
    // `.artex_id`, `zz_artex_verify`: hidden, or the last of a list.
    let n = n.trim_start_matches(['.', '_']);
    let n = n
        .strip_prefix("zz")
        .map_or(n, |r| r.trim_start_matches('_'));
    let digits = |s: &str| s.bytes().take_while(u8::is_ascii_digit).count();
    let ends = |s: &str| !s.starts_with(|c: char| c.is_ascii_alphanumeric());
    if let Some(r) = n.strip_prefix("artx") {
        // (`artx-` or `artx-*` alone is what somebody looks for.)
        let more = r.strip_prefix(['-', '_']);
        return digits(r) > 0 || more.is_some_and(|m| !ends(m));
    }
    let Some(r) = n.strip_prefix("artex") else {
        return false;
    };
    let (apart, r) = match r.strip_prefix(['-', '_']) {
        Some(r) => (true, r),
        None => (false, r),
    };
    let after = |w: &str| r.strip_prefix(w);
    let number = digits(r);
    // (artex-2026, artex-202612)
    let date = r.starts_with("19") || r.starts_with("20");
    after("i").is_some_and(|r| digits(r) >= 3)
        || apart && (4..=6).contains(&number) && !date && ends(&r[number..])
        || WORDS
            .iter()
            .any(|w| after(w).is_some_and(|r| !r.starts_with(|c: char| c.is_ascii_alphabetic())))
        || apart && (after("exec-").is_some() || after("p").is_some_and(|r| digits(r) > 0))
        || n.starts_with("artex_verify")
        || matches!(n, "artex_id" | "artexenc")
}

/// The first part of a path that is such a name. (Not the home of somebody
/// who is called that.)
fn marked_part(path: &str) -> Option<&str> {
    let parts: Vec<&str> = path
        .trim_end_matches(" (deleted)")
        .split(['/', '\\'])
        .collect();
    let home =
        |i: usize| i == 2 && ["home", "users"].contains(&parts[1].to_ascii_lowercase().as_str());
    (0..parts.len())
        .find(|i| marks(parts[*i]) && !home(*i))
        .map(|i| parts[i])
}

/// The word by which the tool sees that a command of its own was run:
/// `sh -c "id; echo ARTX_PERSIST_OK"`. Only where it is printed, and nothing
/// with it: a search for the word is no sign of anything.
fn printed(cmdline: &str) -> Option<String> {
    let (program, rest) = cmdline.split_once(' ')?;
    let name = norm_name(basename(program.trim_matches('"')));
    let prints = |n: &str| matches!(n, "echo" | "printf");
    let text = if prints(&name) {
        cmdline
    } else if procs::is_shell(&name) {
        let gives = |w: &str| {
            let w = w.to_ascii_lowercase();
            matches!(w.as_str(), "/c" | "/k" | "-command")
                || w.starts_with('-') && !w.starts_with("--") && w.len() < 6 && w.ends_with('c')
        };
        let mut from = 0;
        let mut words = rest.split_inclusive(' ');
        words.find(|w| {
            from += w.len();
            gives(w.trim_end())
        })?;
        let text = rest[from..].trim();
        // cmd /c "echo x"
        let whole = text.strip_prefix('"').and_then(|t| t.strip_suffix('"'));
        whole.filter(|t| !t.contains('"')).unwrap_or(text)
    } else {
        return None;
    };
    commands(text).into_iter().find_map(|words| {
        let mut words = words.into_iter();
        words.next().filter(|w| prints(&norm_name(basename(w))))?;
        let mut words = words
            .skip_while(|w| w.starts_with('-'))
            .take_while(|w| !w.contains('>'));
        let word = words.next()?;
        let known = marks(&word) || word == "NEMESIIS-END";
        (known && words.next().is_none()).then(|| clip(&word, 100))
    })
}

/// The commands in a shell's text, each word by word. What is quoted is one
/// word, whatever is in it.
fn commands(text: &str) -> Vec<Vec<String>> {
    let mut out = vec![Vec::new()];
    let mut word = String::new();
    let mut quote = None;
    for c in text.chars().chain(['\n']) {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => word.push(c),
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c.is_whitespace() || ";&|()".contains(c) => {
                if let Some(last) = out.last_mut().filter(|_| !word.is_empty()) {
                    last.push(std::mem::take(&mut word));
                }
                if c != ' ' && c != '\t' {
                    out.push(Vec::new());
                }
            }
            None => word.push(c),
        }
    }
    out
}

// ------------------------------------------------------- only root did this

/// Is there such a file on this host, and can only root have put it there?
/// Asked of the file and not of the process: a process can have any name, and
/// in a namespace of their own users can start anything from any path.
#[cfg(unix)]
pub fn by_root(places: &Places, path: &str) -> bool {
    use super::places;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    let file = Path::new(path);
    if !file.is_absolute() || !places.near(Path::new("/"), file) {
        return false;
    }
    let of = |p: &Path| {
        let m = places::stat(p).ok()?;
        let mode = match m.is_symlink() {
            true => 0, // (Everybody may "write" a link.)
            false => m.mode(),
        };
        // (`crontab` can add to it, but not change what is there.)
        let shared = p == Path::new("/var/spool/cron/crontabs") && mode & 0o1000 != 0;
        Some((m.uid(), if shared { mode & !0o020 } else { mode }))
    };
    of(file).is_some_and(|f| crate::serverhost::only_root_put_it_there(path, f, of))
}

#[cfg(not(unix))]
pub fn by_root(_places: &Places, _path: &str) -> bool {
    false
}

// --------------------------------------------------------------- processes

/// A program that is called like this, or that prints such a word.
pub fn process(p: &ProcInfo, by_root: &dyn Fn(&str) -> bool) -> Option<Said> {
    let words: Vec<&str> = p.cmdline.split_whitespace().collect();
    let script = code::script(&starts::name_of(p), words.get(1..).unwrap_or_default());
    let file = [Some(p.exe.as_str()), script]
        .into_iter()
        .flatten()
        .find_map(|f| Some((f, marked_part(f)?)));
    let argv0 = || words.first().map(|w| basename(w));
    let called = || [Some(p.name.as_str()), argv0()].into_iter().flatten();
    let tool = "ARTEX is a tool that breaks into hosts by itself";
    let test = "A booked security test looks the same.";
    let (name, sure, title, detail) = match file {
        Some((f, name)) if by_root(f) => (
            name.to_string(),
            true,
            None,
            format!("{tool}, and names like this one are its own. The file {f} belongs to root and lies where only root can put it: treat this host as taken over. {test}"),
        ),
        _ => {
            let name = file.map(|(_, n)| n).or_else(|| called().find(|n| marks(n)));
            match name {
                Some(name) => (
                    name.to_string(),
                    false,
                    None,
                    format!("{tool}, and names like this one are its own. Anybody can give a program a name, so this alone does not prove it. {test}"),
                ),
                None => {
                    let word = printed(&p.cmdline)?;
                    let title = format!("A command printed a word that the attack tool ARTEX uses: {word}");
                    let detail = format!("{tool}. It has such a word printed to see whether its commands are run on a host. Anybody can print a word, so this alone does not prove it. {test}");
                    (word, false, Some(title), detail)
                }
            }
        }
    };
    let severity = if sure {
        Severity::High
    } else {
        Severity::Medium
    };
    let name = clip(&name, 100);
    let title =
        title.unwrap_or_else(|| format!("{name} has a name that the attack tool ARTEX uses"));
    let key = super::without_numbers(&name);
    let finding = procs::base(RULE, severity, title, p)
        .detail(detail)
        .ev("campaign", TOOL)
        .ev("campaign_name", &name)
        .ev("script", script.map(|s| clip(s, 300)).unwrap_or_default());
    Some(Said {
        finding,
        key,
        hide: Vec::new(),
    })
}

// ---------------------------------------------------------- other findings

/// Say so where another rule's finding is about something with such a name.
/// What only root can have put there is then high (or `most`, if that is
/// less), and not one change among many.
pub fn mark(f: &mut Finding, most: Severity, by_root: &dyn Fn(&str) -> bool) {
    if f.evidence.contains_key("campaign") {
        return;
    }
    let get = |k: &str| f.evidence.get(k).map(String::as_str);
    let path = get("path").unwrap_or_default();
    let new = f.changed_lines.lines().filter_map(|l| l.strip_prefix("+ "));
    let new: Vec<&str> = new.collect();
    let started = programs::started_by(path, &new.join("\n"));
    let line = started
        .iter()
        .find_map(|p| marked_part(p.to_str()?).map(str::to_string));
    let file = ["path", "exe", "dropped", "image_path"]
        .iter()
        .find_map(|k| marked_part(get(k)?).map(str::to_string));
    let named = || {
        let account = f.rule.starts_with("account.").then_some("user");
        let mut keys = ["service", "process"].into_iter().chain(account);
        keys.find_map(|k| get(k).filter(|n| marks(n)).map(str::to_string))
    };
    let word = || ["command", "cmdline"].iter().find_map(|k| printed(get(k)?));
    let in_line = line.is_some();
    let Some(name) = file.or(line).or_else(named).or_else(word) else {
        return;
    };
    // (Not for what is taken away or changed: that is somebody who cleans up.)
    let added = in_line || get("change").is_none_or(|c| c == "created");
    let only_root = || match f.rule.as_str() {
        "persist.service_installed" => true,
        r => r.starts_with("fim.") && added && by_root(path),
    };
    if f.severity == Severity::Medium && !f.expected && only_root() {
        f.severity = most.clamp(Severity::Medium, Severity::High);
    }
    let name = clip(&name, 100);
    f.detail = format!(
        "{} The attack tool ARTEX uses names like '{}'.",
        f.detail, name
    );
    f.evidence.insert("campaign".into(), TOOL.into());
    f.evidence.insert("campaign_name".into(), name);
}

#[cfg(test)]
mod tests {
    use super::super::starts::tests::p;
    use super::super::{anything, mark_campaign};
    use super::*;
    use crate::config::{Config, RuleCfg};

    #[test]
    fn names_of_the_tool_and_of_nobody_else() {
        for yes in [
            "artx-ngx",
            "artx-guard.timer",
            "artx-ngx-chisel",
            "_artx-x",
            "artx5v",
            "ARTX_PERSIST_OK",
            "ARTX123",
            "zzartx0000.php",
            "artex-i8831-verify",
            "artex_i4324_proxy",
            "artex-7421",
            "artex-45861-helm-beacon",
            "artex-probe-12345",
            "ArtexProbe",
            "artex_backdoor",
            "artex-pgrecon-1",
            "artex-exec-9",
            "artex-p5",
            "zz_artex_verify",
            ".artex_id",
            "ArtexEnc",
        ] {
            assert!(marks(yes), "{}", yes);
        }
        for no in [
            "",
            "artx",
            "artx.conf",
            "artxyz",
            "artx-",
            "artx-*",
            "Artex",
            "artex.service",
            "artex-agent",
            "artex-worker",
            "artex-shop",
            "artex-i18n",
            "artex-2026",
            "artex-202612",
            "artex-20261231",
            "artex-1234x",
            "artex-probes-list",
            "artex-ips",
            "artex_ips.csv",
            "artex-in",
            "artex-v4",
            "artex4",
            "artex.rules",
            "artex-detector",
            "stopartex.com",
            "vertex",
            "cortex-123456",
            "StartExecution",
        ] {
            assert!(!marks(no), "{}", no);
        }
        for (path, part) in [
            ("/usr/local/bin/artx-1 (deleted)", Some("artx-1")),
            ("/opt/artx-ngx/bin/tool", Some("artx-ngx")),
            (r"C:\ProgramData\artx5v\x.exe", Some("artx5v")),
            ("/home/artx1/bin/x", None),
            (r"C:\Users\artx1\x.exe", None),
            ("/home/ann/artx-1", Some("artx-1")),
            ("artx-1.sh", Some("artx-1.sh")),
            ("/usr/bin/id", None),
            ("", None),
        ] {
            assert_eq!(marked_part(path), part, "{}", path);
        }
    }

    #[test]
    fn a_word_counts_where_it_is_printed() {
        for (cmd, word) in [
            ("sh -c id; echo ARTX_PERSIST_OK", "ARTX_PERSIST_OK"),
            ("/bin/bash -lc id && echo 'artex-7421'", "artex-7421"),
            ("sh -c id\necho -n NEMESIIS-END", "NEMESIIS-END"),
            (
                "sh -c (printf \"ARTX_PERSIST_OK\" > /tmp/x)",
                "ARTX_PERSIST_OK",
            ),
            ("cmd.exe /d /c echo artex-7421", "artex-7421"),
            (r#"cmd /c "echo artex-7421""#, "artex-7421"),
            ("powershell.exe -NoProfile -Command echo artx-1", "artx-1"),
            ("echo ARTX_PERSIST_OK", "ARTX_PERSIST_OK"),
        ] {
            assert_eq!(printed(cmd).as_deref(), Some(word), "{}", cmd);
        }
        for cmd in [
            "grep -r ARTX_PERSIST_OK /",
            "sh -c grep -r ARTX_PERSIST_OK /var/log",
            "sh -c echo \"looking for ARTX_PERSIST_OK\"",
            "sh -c echo looking for ARTX_PERSIST_OK",
            "sh -c find / -name 'artx-*'",
            "sh -c echo 'x; echo ARTX_PERSIST_OK'",
            "ssh host echo ARTX_PERSIST_OK",
            "sh /srv/x.sh echo ARTX_PERSIST_OK",
            "sh -c echo NEMESIIS",
            "sh",
            "sh -c",
        ] {
            assert_eq!(printed(cmd), None, "{}", cmd);
        }
    }

    const HOST: &str = "/usr/local/bin/";

    fn seen(exe: &str, cmd: &str) -> Option<(Severity, String)> {
        let t = process(&p(9, 1, exe, cmd), &|f| f.starts_with(HOST))?;
        let f = t.finding;
        assert_eq!(f.evidence["campaign"], "ARTEX");
        Some((f.severity, f.evidence["campaign_name"].clone()))
    }

    #[test]
    fn high_rests_on_a_file_that_only_root_can_have_put_there() {
        use Severity::*;
        for (exe, cmd, sev, name) in [
            (
                "/usr/local/bin/artx-ngx-chisel",
                "x client",
                High,
                "artx-ngx-chisel",
            ),
            (
                "/usr/bin/bash",
                "bash /usr/local/bin/artx-guard.sh",
                High,
                "artx-guard.sh",
            ),
            (
                "/usr/bin/python3",
                "python3 -u /usr/local/bin/artx-1.py",
                High,
                "artx-1.py",
            ),
            // Anybody can do all of these.
            ("/home/ann/artx-1", "artx-1", Medium, "artx-1"),
            ("/tmp/artx-1", "./artx-1", Medium, "artx-1"),
            ("/usr/bin/sudo", "artx-1 -S", Medium, "artx-1"),
            ("/usr/bin/perl", "perl artx-1.pl", Medium, "artx-1.pl"),
            (
                "/usr/bin/dash",
                "sh -c id; echo ARTX_PERSIST_OK",
                Medium,
                "ARTX_PERSIST_OK",
            ),
        ] {
            assert_eq!(seen(exe, cmd), Some((sev, name.into())), "{} {}", exe, cmd);
        }
        for (exe, cmd) in [
            ("/usr/bin/cat", "cat /usr/local/bin/artx-1"),
            ("/usr/bin/rm", "rm -f /etc/cron.d/artx-ngx"),
            ("/usr/bin/grep", "grep -rE artx-|artex- /etc"),
            ("/usr/bin/dash", "sh -c test -e /etc/cron.d/artx-ngx"),
            ("/home/artx1/bin/x", "x"),
        ] {
            assert_eq!(seen(exe, cmd), None, "{} {}", exe, cmd);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn what_only_root_can_have_put_there() {
        use std::os::unix::fs::MetadataExt;
        let places = Places::now();
        // (Not in every sandbox a test runs in.)
        let roots = std::fs::metadata("/").is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0);
        assert_eq!(by_root(&places, "/proc/version"), roots);
        assert!(!by_root(&places, "/proc/version/x"));
        assert!(!by_root(&places, "proc/version"));
        assert!(!by_root(&places, "/usr/../proc/version"));
        // (Such links belong to root, wherever they lead.)
        for link in ["/proc/self/root/proc/version", "/proc/thread-self/cwd/x"] {
            assert!(!by_root(&places, link), "{}", link);
        }
        let f = std::env::temp_dir().join(format!("artx-1-{}", std::process::id()));
        std::fs::write(&f, "x").unwrap();
        assert!(!by_root(&places, &f.to_string_lossy()), "anybody could");
        std::fs::remove_file(&f).unwrap();
    }

    fn marked(rule: &str, sev: Severity, ev: &[(&str, &str)], lines: &str) -> Finding {
        let mut f = Finding::new(rule, sev, "x").detail("Something changed.");
        for (k, v) in ev {
            f = f.ev(k, v);
        }
        f.changed_lines = lines.into();
        mark(&mut f, Severity::High, &|f| {
            f.starts_with("/etc/") || f == "/var/spool/cron/crontabs/root"
        });
        f
    }

    #[test]
    fn other_findings_are_raised_where_only_root_can_be_behind_them() {
        use Severity::*;
        let cron = "* * * * * root /usr/local/bin/artx-ngx-chisel client x";
        let line = |l: &str| format!("- # old\n+ {}", l);
        let new = [("change", "created")];
        for (rule, path, change, lines, want) in [
            ("fim.cron", "/etc/cron.d/artx-ngx", "created", "", High),
            ("fim.cron", "/etc/crontab", "modified", cron, High),
            (
                "fim.cron",
                "/var/spool/cron/crontabs/root",
                "modified",
                "@reboot /opt/artx-1/x",
                High,
            ),
            (
                "fim.systemd_unit",
                "/etc/systemd/system/artx-guard.timer",
                "created",
                "",
                High,
            ),
            (
                "fim.systemd_unit",
                "/etc/systemd/system/a.service",
                "modified",
                "ExecStart=-/opt/artx-1/x",
                High,
            ),
            // Somebody cleans up.
            ("fim.cron", "/etc/cron.d/artx-ngx", "modified", "", Medium),
            (
                "fim.cron",
                "/etc/cron.d/artx-ngx",
                "permissions changed (644 -> 0)",
                "",
                Medium,
            ),
            ("fim.cron", "/srv/gone/artx-ngx", "deleted", "", Medium),
            // Users can do this.
            (
                "fim.cron",
                "/var/spool/cron/crontabs/ann",
                "modified",
                "* * * * * /home/ann/artx-1",
                Medium,
            ),
            ("web.script_written", "/srv/zzartx0000.php", "", "", Medium),
        ] {
            let ev = [("path", path), ("change", change)];
            let f = marked(rule, Medium, &ev, &line(lines));
            assert_eq!(f.severity, want, "{} {}", path, lines);
            assert_eq!(f.evidence["campaign"], "ARTEX", "{}", path);
            assert!(f.detail.ends_with("'."), "{}", f.detail);
        }
        let service = [("image_path", r"C:\ProgramData\artx5v\x.exe")];
        let f = marked("persist.service_installed", Medium, &service, "");
        assert_eq!(f.severity, High);
        let account = [("user", "artex-i8831-verify")];
        let f = marked("account.created", High, &account, "");
        assert_eq!(f.evidence["campaign_name"], "artex-i8831-verify");
        // Jobs that look for it, or that somebody switched off.
        for l in [
            "* * * * * root test -x /usr/local/bin/artx-1 && logger found",
            "0 3 * * * root rm -f /etc/cron.d/artx-ngx",
            "# * * * * * root /usr/local/bin/artx-1",
        ] {
            let ev = [("path", "/etc/crontab"), ("change", "modified")];
            let f = marked("fim.cron", Medium, &ev, &line(l));
            assert!(!f.evidence.contains_key("campaign"), "{}", l);
            assert_eq!((f.severity, f.detail.len()), (Medium, 18), "{}", l);
        }
        // Configuration management put it there.
        let mut f = Finding::new("fim.cron", Medium, "x").ev("path", "/etc/cron.d/artx-ngx");
        f = f.ev(new[0].0, new[0].1);
        f.expected = true;
        mark(&mut f, High, &|_| true);
        assert_eq!((f.severity, f.evidence.len()), (Medium, 4));
    }

    #[test]
    fn the_settings_decide_whether_and_how_far_it_raises() {
        let service = || {
            Finding::new("persist.service_installed", Severity::Medium, "x")
                .ev("service", "artx-guard")
        };
        let with = |text: &str| {
            let cfg = Config::parse(text).unwrap();
            let f = crate::detect::apply_rule_overrides(&cfg, vec![service()]);
            let f = f.into_iter().next().unwrap();
            (f.severity, f.evidence.contains_key("campaign"))
        };
        let all = "[detect]\nprofile = \"extended\"\n";
        let own = "[rules.\"proc.campaign_name\"]\n";
        assert_eq!(with(all), (Severity::High, true));
        let set = format!("{all}{own}severity = \"medium\"");
        assert_eq!(with(&set), (Severity::Medium, true));
        assert_eq!(
            with(&format!("{all}{own}enabled = false")),
            (Severity::Medium, false)
        );
        // What is set for the rule itself is what counts in the end.
        let set = format!("{all}[rules.\"persist.service_installed\"]\nseverity = \"low\"");
        assert_eq!(with(&set), (Severity::Low, true));
        // The default profile reports what it did before.
        let mut cfg = Config::default();
        let on = RuleCfg {
            enabled: Some(true),
            severity: None,
        };
        cfg.rules.insert("persist.service_installed".into(), on);
        let mut f = service();
        mark_campaign(&cfg, &mut f);
        assert_eq!((f.severity, f.evidence.len()), (Severity::Medium, 1));
    }

    #[test]
    fn anything_can_be_read() {
        anything::texts(include_str!("campaign.rs"), |r, t| {
            printed(t);
            printed(&format!("sh -c {}", t));
            marked_part(t);
            process(&anything::process(r, "sh", t), &|_| false);
            marked("fim.cron", Severity::Medium, &[("path", t)], t);
        });
    }
}
