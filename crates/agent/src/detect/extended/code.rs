//! Where an interpreter gets its program from, going by its arguments.

use crate::detect::shells::versioned;

/// What an interpreter runs.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Given<'a> {
    /// It is in the arguments, after this option.
    Code(&'a str),
    /// Whatever comes in through its standard input.
    Input,
    Script(&'a str),
    /// `python3 -m http.server`
    Module(&'a str),
    /// Only tells its version and the like.
    Nothing,
}

/// The options of an interpreter that matter here.
struct Options {
    /// The code follows, in the same word or in the next.
    code: &'static str,
    /// These have a value, in the same word or in the next.
    value: &'static str,
    /// These have one only in the same word.
    rest: &'static str,
    /// Tell something, and run no program.
    tells: &'static str,
    module: Option<char>,
    script: Option<char>,
    long_code: &'static [&'static str],
    long_value: &'static [&'static str],
    long_script: &'static [&'static str],
}

const NONE: Options = Options {
    code: "",
    value: "",
    rest: "",
    tells: "",
    module: None,
    script: None,
    long_code: &[],
    long_value: &[],
    long_script: &[],
};

fn options(name: &str) -> Option<Options> {
    let is = |program: &str| versioned(name, program);
    Some(if is("python") || is("pypy") || is("platform-python") {
        Options {
            code: "c",
            value: "WX",
            tells: "Vh",
            module: Some('m'),
            long_value: &["check-hash-based-pycs"],
            ..NONE
        }
    } else if is("perl") {
        Options {
            code: "eE",
            value: "I",
            rest: "MmFxiCDV",
            tells: "cvh",
            ..NONE
        }
    } else if is("ruby") {
        Options {
            code: "e",
            value: "rICE",
            rest: "xKWTiF",
            tells: "chv",
            long_value: &["encoding", "external-encoding", "internal-encoding"],
            ..NONE
        }
    } else if is("php") {
        Options {
            code: "rBRE",
            value: "dczSt",
            script: Some('f'),
            tells: "imvhlsw",
            long_code: &["run", "process-begin", "process-code", "process-end"],
            long_value: &["define", "php-ini", "zend-extension", "server", "docroot"],
            long_script: &["file", "process-file"],
            ..NONE
        }
    } else if is("node") || is("nodejs") || is("bun") || is("deno") {
        Options {
            code: "ep",
            value: "rC",
            tells: "vh",
            long_code: &["eval", "print"],
            long_value: &["require", "import", "loader", "conditions", "env-file"],
            ..NONE
        }
    } else if is("lua") || is("luajit") {
        Options {
            code: "e",
            value: "l",
            tells: "v",
            ..NONE
        }
    } else if is("tclsh") {
        NONE
    } else {
        return None;
    })
}

/// Does this program run what others wrote?
pub fn interpreter(name: &str) -> bool {
    options(name).is_some()
}

/// The same for a shell.
pub fn shell<'a>(args: &[&'a str]) -> Given<'a> {
    let mut it = args.iter().filter(|a| !a.starts_with('+'));
    while let Some(arg) = it.next() {
        let Some(o) = arg.strip_prefix('-').filter(|o| !o.is_empty()) else {
            let input = ["-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"].contains(arg);
            return if input {
                Given::Input
            } else {
                Given::Script(arg)
            };
        };
        match o {
            "-" => return it.next().map_or(Given::Input, |s| Given::Script(s)),
            "-rcfile" | "-init-file" => drop(it.next()),
            "-version" | "-help" => return Given::Nothing,
            o if o.starts_with('-') => {}
            o => match o.find(['c', 's']) {
                Some(i) if o[i..].starts_with('c') => return Given::Code(&arg[..i + 2]),
                Some(_) => return Given::Input,
                None if o.ends_with(['o', 'O']) => drop(it.next()),
                None => {}
            },
        }
    }
    Given::Input
}

/// What it was given, and what its options name before that: a library, a
/// configuration file. `None`: not an interpreter that is known here. `args`:
/// without its own name, and really read.
pub fn given<'a>(name: &str, args: &[&'a str]) -> Option<(Given<'a>, Vec<&'a str>)> {
    let o = options(name)?;
    let mut values = Vec::new();
    let input = |f: &str| {
        matches!(
            f,
            "-" | "/dev/stdin" | "/dev/fd/0" | "/proc/self/fd/0" | "/proc/thread-self/fd/0"
        )
    };
    let script = |f: Option<&&'a str>| match f {
        None => Given::Input,
        Some(f) if input(f) => Given::Input,
        Some(f) => Given::Script(f),
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if *arg == "--" {
            // `php -- a b`: arguments for the program on standard input.
            let given = match versioned(name, "php") {
                true => Given::Input,
                false => script(it.next()),
            };
            return Some((given, values));
        }
        if let Some(long) = arg.strip_prefix("--") {
            let (long, value) = match long.split_once('=') {
                Some((l, v)) => (l, Some(v)),
                None => (long, None),
            };
            if o.long_code.contains(&long) {
                return Some((Given::Code(&arg[..long.len() + 2]), values));
            }
            if o.long_script.contains(&long) {
                let file = value.or_else(|| it.next().copied());
                return Some((script(file.as_ref()), values));
            }
            if matches!(long, "version" | "help") {
                return Some((Given::Nothing, values));
            }
            if o.long_value.contains(&long) {
                values.extend(value.or_else(|| it.next().copied()));
            }
            continue;
        }
        let Some(short) = arg.strip_prefix('-').filter(|s| !s.is_empty()) else {
            return Some((script(Some(arg)), values));
        };
        for (i, c) in short.char_indices() {
            let glued = Some(&short[i + c.len_utf8()..]).filter(|v| !v.is_empty());
            let mut value = || glued.or_else(|| it.next().copied());
            if o.code.contains(c) {
                return Some((Given::Code(&arg[..1 + i + c.len_utf8()]), values));
            }
            if o.module == Some(c) {
                return Some((value().map_or(Given::Nothing, Given::Module), values));
            }
            if o.script == Some(c) {
                return Some((script(value().as_ref()), values));
            }
            if o.tells.contains(c) {
                return Some((Given::Nothing, values));
            }
            if o.value.contains(c) {
                values.extend(value());
                break;
            }
            if o.rest.contains(c) {
                break;
            }
        }
    }
    Some((Given::Input, values))
}

/// The file, or the module, that an interpreter or a shell was given to run.
pub fn script<'a>(name: &str, args: &[&'a str]) -> Option<&'a str> {
    let given = match crate::detect::procs::is_shell(name) {
        true => shell(args),
        false => given(name, args)?.0,
    };
    match given {
        Given::Script(s) | Given::Module(s) => Some(s),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::extended::anything;

    fn of(cmd: &str) -> Given<'_> {
        let words: Vec<&str> = cmd.split(' ').collect();
        given(words[0], &words[1..]).unwrap().0
    }

    #[test]
    fn code_wherever_it_stands() {
        for cmd in [
            "python3 -c x",
            "python3 -cprint(1)",
            "python3 -W ignore -c x",
            "python3 -Wignore -Ic x",
            "python3 -X utf8 -uc x",
            "python3.12 --check-hash-based-pycs never -c x",
            "perl -e x",
            "perl -we x",
            "perl -Mstrict -e x",
            "perl -I /tmp -e x",
            "perl -I/tmp -ne x",
            "perl -0777 -ne x",
            "perl -lane x",
            "perl -0777pe x",
            "ruby -rsocket -e x",
            "ruby -r socket -ex",
            "php -r x",
            "php -d display_errors=1 -r x",
            "php -ddisplay_errors=1 -rx",
            "php -n --run x",
            "php8.2 -B x",
            "node -e x",
            "node -pe x",
            "node -r ./x.js --eval x",
            "node --print=x",
            "nodejs --input-type=module -e x",
            "lua5.4 -e x",
            "lua -l socket -e x",
        ] {
            assert!(matches!(of(cmd), Given::Code(_)), "{}", cmd);
        }
    }

    #[test]
    fn a_program_through_a_pipe() {
        for cmd in [
            "python3 -",
            "python3 -u -",
            "python3 -u",
            "python3 /dev/stdin",
            "perl /dev/fd/0",
            "perl",
            "php",
            "php -- a b",
            "php -f /dev/stdin",
            "lua5.4 -",
            "node -",
            "ruby -W0 -",
        ] {
            assert_eq!(of(cmd), Given::Input, "{}", cmd);
        }
    }

    #[test]
    fn scripts_and_what_they_are_given() {
        for (cmd, script) in [
            ("python3 /srv/a.py -c x", "/srv/a.py"),
            ("python3 -u -W ignore /srv/a.py", "/srv/a.py"),
            ("perl -w -I /srv/lib /srv/a.pl -e", "/srv/a.pl"),
            (
                "php -d memory_limit=1G /srv/artisan queue:work",
                "/srv/artisan",
            ),
            ("php -c /etc/php.ini -f /srv/a.php", "/srv/a.php"),
            ("php -q /srv/a.php -r", "/srv/a.php"),
            ("node --require ./x.js /srv/a.js -e", "/srv/a.js"),
            ("node --max-old-space-size=99 /srv/a.js", "/srv/a.js"),
            ("ruby -- /srv/a.rb", "/srv/a.rb"),
            ("lua a.lua -e x", "a.lua"),
            ("tclsh a.tcl", "a.tcl"),
        ] {
            assert_eq!(of(cmd), Given::Script(script), "{}", cmd);
        }
        assert_eq!(
            of("python3 -m http.server 80"),
            Given::Module("http.server")
        );
        assert_eq!(of("python3 -Im pip"), Given::Module("pip"));
        for cmd in [
            "python3 -V",
            "php -v",
            "php -i",
            "node --version",
            "perl -v",
        ] {
            assert_eq!(of(cmd), Given::Nothing, "{}", cmd);
        }
        let words = ["-I", "/tmp", "-c", "/tmp/x.ini"];
        assert_eq!(given("perl", &words[..2]).unwrap().1, ["/tmp"]);
        assert_eq!(given("php", &words[2..]).unwrap().1, ["/tmp/x.ini"]);
        assert!(given("awk", &["{print}"]).is_none());
        assert!(given("pythonista", &[]).is_none());
    }

    #[test]
    fn a_shell_that_only_tells_something() {
        for (args, want) in [
            (&["--version"][..], Given::Nothing),
            (&["--help"], Given::Nothing),
            (&["--login"], Given::Input),
            (&["-c", "bash --version"], Given::Code("-c")),
            (&["/srv/a.sh", "--version"], Given::Script("/srv/a.sh")),
        ] {
            assert_eq!(shell(args), want, "{:?}", args);
        }
    }

    /// Whatever stands there, it must not stop the agent.
    #[test]
    fn anything_can_be_read() {
        anything::texts(include_str!("code.rs"), |r, t| {
            let words: Vec<&str> = t.split(' ').collect();
            let name = r.of(&[
                "python3", "perl", "php", "ruby", "node", "lua", "bash", "sh",
            ]);
            given(name, &words);
            interpreter(t);
        });
    }
}
