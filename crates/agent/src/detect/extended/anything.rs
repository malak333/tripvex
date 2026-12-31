//! For tests: text like what stands in files and command lines, at random.
//! A parser that panics stops the agent, and any user can write such a file.

use tripvex_common::ProcInfo;

pub struct Random(u64);

impl Random {
    pub fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % n.max(1)
    }

    pub fn of<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[self.below(from.len())]
    }
}

const ODD: &[&str] = &[
    "\u{e9}",
    "\u{1F600}",
    "\u{a0}",
    "\u{130}",
    "\u{fffd}",
    "-\u{e9}",
    "\u{e9}=",
    "=",
    "@",
    ":",
    "/",
    "//",
    "\"",
    "'",
    "`",
    "$(",
    ")",
    "{",
    "}",
    "${",
    "|",
    "&&",
    ";",
    "<",
    ">",
    "\n",
    "\t",
    "  ",
    "-",
    "--",
    "#",
    "\\",
    "\\\n",
    "%",
    "*",
    "?",
    "[",
    "]",
    "!",
    "~",
    ".",
    "0",
    "-1",
    "99999999999999999999",
    "\0",
    "\r\n",
];

/// The words that stand in the source of a parser are those it looks for.
fn words(source: &str) -> Vec<&str> {
    source
        .lines()
        .flat_map(|l| l.split('"').skip(1).step_by(2))
        .filter(|w| !w.is_empty() && w.len() < 300)
        .collect()
}

/// Many texts made of these words and of odd characters.
pub fn texts(source: &str, mut each: impl FnMut(&mut Random, &str)) {
    let words = words(source);
    for i in 0..1500u64 {
        let mut r = Random((i + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut text = String::new();
        for _ in 0..r.below(if i % 50 == 0 { 300 } else { 14 }) + 1 {
            let word = r.of(&words);
            match r.below(6) {
                0 | 1 => text.push_str(r.of(ODD)),
                2 => {
                    let some = r.below(word.chars().count() + 1);
                    text.extend(word.chars().take(some));
                }
                _ => text.push_str(word),
            }
            if r.below(3) > 0 {
                text.push(if r.below(12) == 0 { '\n' } else { ' ' });
            }
        }
        each(&mut r, &text);
    }
}

/// A process that does not exist, with such a command line.
pub fn process(r: &mut Random, name: &str, text: &str) -> ProcInfo {
    ProcInfo {
        pid: 4_000_000,
        ppid: 4_000_001,
        name: name.into(),
        exe: format!("/usr/bin/{}", name),
        cmdline: format!("{} {}", name, text),
        user: r.of(&["root", "www-data", "1000", ""]).into(),
        start: 5,
        ..Default::default()
    }
}
