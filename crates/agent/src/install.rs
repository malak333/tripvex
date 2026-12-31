//! `tripvex-agent install` / `uninstall`: copy the binary into place, write a
//! starter config, and register a boot-time service with the native service
//! manager (systemd, SysV init, launchd, or the Windows Task Scheduler).

use crate::config::{default_config_path, default_state_dir, example, Config};
use crate::util::{cmd_ok, restrict_permissions, write_private};
use std::path::{Path, PathBuf};

fn bin_dest() -> PathBuf {
    if cfg!(windows) {
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
        PathBuf::from(pf).join("Tripvex").join("tripvex-agent.exe")
    } else {
        PathBuf::from("/usr/local/sbin/tripvex-agent")
    }
}

fn io<T>(what: &str, r: std::io::Result<T>) -> Result<T, String> {
    r.map_err(|e| format!("{}: {}", what, e))
}

/// Give the installed binary to `owner` (uid and gid), executable by all and
/// writable by the owner only. Windows takes both from the directory.
fn own_binary(path: &Path, owner: (u32, u32)) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
            .and_then(|()| std::os::unix::fs::chown(path, Some(owner.0), Some(owner.1)))
            .map_err(|e| {
                format!(
                    "making root the owner of {} (without that, another user could replace what root runs): {}",
                    path.display(),
                    e
                )
            })?;
    }
    #[cfg(not(unix))]
    let _ = (path, owner);
    Ok(())
}

/// Put a copy of `src` at `dest`, belonging to `owner`. It is written under a
/// temp name and renamed, so a running agent is replaced atomically.
fn place_binary(src: &Path, dest: &Path, owner: (u32, u32)) -> Result<(), String> {
    let tmp = dest.with_extension("new");
    // Left by an install that was interrupted.
    let _ = std::fs::remove_file(&tmp);
    let done = (|| {
        // Not `fs::copy`: on macOS it clones the file, and a clone made by
        // root keeps the owner of the original.
        let copied = (|| {
            let mut from = std::fs::File::open(src)?;
            let mut to = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)?;
            std::io::copy(&mut from, &mut to)?;
            to.sync_all()
        })();
        io("copying the binary", copied)?;
        own_binary(&tmp, owner)?;
        if std::fs::rename(&tmp, dest).is_err() {
            let _ = std::fs::remove_file(dest);
            io("installing the binary", std::fs::rename(&tmp, dest))?;
        }
        Ok(())
    })();
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done
}

/// What `tripvex-agent install` was asked for.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options<'a> {
    pub config: Option<&'a Path>,
    pub server: Option<&'a str>,
    pub token: Option<&'a str>,
    pub ca_file: Option<&'a Path>,
    pub allow_http: bool,
    pub replace_config: bool,
}

/// What will happen to the configuration. Worked out, and refused if need
/// be, before anything on the host is changed.
#[derive(Debug, Default)]
struct Plan {
    /// Files to write, in this order.
    write: Vec<(PathBuf, Vec<u8>)>,
    /// What to tell the administrator.
    notes: Vec<String>,
}

/// An agent.toml that is already there is kept unless `--config` or
/// `--replace-config` says otherwise: running the install command again is
/// how an agent is upgraded, and must not undo what was set on this host.
fn plan_config(o: &Options, cfg_path: &Path, now: u64) -> Result<Plan, String> {
    let shown = cfg_path.display();
    // (Also a link that leads nowhere is somebody's.)
    let exists = cfg_path.symlink_metadata().is_ok();
    let old = if exists {
        Some(io(
            &format!("reading the existing config {}", shown),
            std::fs::read(cfg_path),
        )?)
    } else {
        None
    };
    let mut plan = Plan::default();

    if let Some(src) = o.config {
        if o.ca_file.is_some() {
            return Err(
                "--ca-file goes with --server; with --config, set server.ca_file in that file"
                    .into(),
            );
        }
        if o.server.is_some() {
            plan.notes
                .push("note: --config was given, so --server is not used".into());
        }
        let text = io("reading the supplied config", std::fs::read_to_string(src))?;
        Config::parse(&text).map_err(|e| format!("{}: {}", src.display(), e))?;
        if old.as_deref() == Some(text.as_bytes()) {
            plan.notes
                .push(format!("config unchanged: {} is the same file", shown));
            return Ok(plan);
        }
        plan.back_up(cfg_path, old, now);
        plan.write.push((cfg_path.to_path_buf(), text.into_bytes()));
        plan.notes.push(format!("installed config: {}", shown));
        return Ok(plan);
    }

    if let Some(old) = old.as_deref().filter(|_| !o.replace_config) {
        plan.notes.push(format!(
            "kept existing config: {} (nothing in it was changed)",
            shown
        ));
        plan.notes.extend(differences(o, old));
        return Ok(plan);
    }

    let (url, token) = match (o.server, o.token) {
        (Some(u), Some(t)) => (u, t),
        (None, None) if !o.replace_config && o.ca_file.is_none() => {
            plan.write
                .push((cfg_path.to_path_buf(), example().into_bytes()));
            plan.notes.push(format!(
                "wrote starter config: {} (edit server.urls and server.token)",
                shown
            ));
            return Ok(plan);
        }
        _ => return Err(
            "a new config needs both --server and --token (or TRIPVEX_TOKEN in the environment)"
                .into(),
        ),
    };
    let ca = match o.ca_file {
        Some(src) => {
            let pem = read_ca(src)?;
            let dest = ca_path(cfg_path);
            let there = std::fs::read(&dest).ok();
            if there.as_deref() != Some(&pem[..]) {
                // The old config, kept as a backup, still means this one.
                plan.back_up(&dest, there, now);
                plan.write.push((dest.clone(), pem));
            }
            plan.notes
                .push(format!("CA certificate: {}", dest.display()));
            Some(dest)
        }
        None => None,
    };
    let text = new_config(url, token, ca.as_deref(), o.allow_http)?;
    if ca.is_none() {
        let before = old
            .as_deref()
            .and_then(parsed)
            .and_then(|c| c.server.ca_file);
        if let Some(f) = before {
            plan.notes.push(format!(
                "WARNING: the config that was replaced trusted the CA in {}, the new one does not. If the server's certificate needs it, install again with --replace-config --ca-file {}",
                f.display(),
                f.display()
            ));
        }
    }
    plan.back_up(cfg_path, old, now);
    plan.write.push((cfg_path.to_path_buf(), text.into_bytes()));
    plan.notes.push(format!("wrote config: {}", shown));
    Ok(plan)
}

impl Plan {
    /// Keep `old`, the content of `path`, beside it.
    fn back_up(&mut self, path: &Path, old: Option<Vec<u8>>, now: u64) {
        let Some(old) = old else { return };
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        // Never over an earlier backup, even one of the same second.
        let bak = (0..)
            .map(|n| {
                path.with_file_name(match n {
                    0 => format!("{}.bak-{}", name, now),
                    n => format!("{}.bak-{}-{}", name, now, n),
                })
            })
            .find(|p| p.symlink_metadata().is_err())
            .unwrap_or_default();
        self.notes
            .push(format!("kept the previous {} as {}", name, bak.display()));
        self.write.push((bak, old));
    }

    fn carry_out(self) -> Result<Vec<String>, String> {
        for (path, data) in &self.write {
            // Owner only: these hold the token.
            io(
                &format!("writing {}", path.display()),
                write_private(path, data),
            )?;
        }
        Ok(self.notes)
    }
}

fn ca_path(cfg_path: &Path) -> PathBuf {
    cfg_path.with_file_name("server-ca.pem")
}

fn parsed(text: &[u8]) -> Option<Config> {
    Config::parse(std::str::from_utf8(text).ok()?).ok()
}

/// The starter config with the server filled in; everything else keeps its
/// default.
fn new_config(
    url: &str,
    token: &str,
    ca_file: Option<&Path>,
    allow_http: bool,
) -> Result<String, String> {
    let u = tripvex_common::http::parse_url(url).map_err(|e| format!("--server: {}", e))?;
    let unsafe_in_toml = |s: &str| s.chars().any(|c| c.is_control() || matches!(c, '"' | '\\'));
    if unsafe_in_toml(url) || url.contains(char::is_whitespace) {
        return Err("--server: not a usable URL".into());
    }
    if token.len() < 24 || unsafe_in_toml(token) {
        return Err("--token must be the token printed by `tripvex-server gen-token`".into());
    }
    if !u.https && !allow_http && !crate::serverhost::is_loopback_host(&u.host) {
        return Err(format!(
            "--server {}: over plain http, anyone on the way can read the token and forge or drop alerts. Give the server a certificate and use https:// (--ca-file for one of your own making), or add --allow-http to accept this, for a test",
            url
        ));
    }
    let mut text = example()
        .replace(
            "urls = [\"https://tripvex.example.com:8443\"]",
            &format!("urls = [\"{}\"]", url),
        )
        .replace("token = \"CHANGE-ME\"", &format!("token = \"{}\"", token));
    let ca_text = ca_file.map(|p| p.to_string_lossy().replace('\\', "\\\\"));
    if let Some(ca) = &ca_text {
        text = text.replace(
            "# ca_file = \"/etc/tripvex/server-ca.pem\"",
            &format!("ca_file = \"{}\"", ca),
        );
    }
    let c = Config::parse(&text)?;
    if c.server.urls != [url] || c.server.token != token || c.server.ca_file.as_deref() != ca_file {
        return Err("internal error: the starter config could not be filled in".into());
    }
    Ok(text)
}

/// The CA file to trust: certificates, and nothing that must stay secret.
fn read_ca(src: &Path) -> Result<Vec<u8>, String> {
    let what = format!("--ca-file {}", src.display());
    let pem = io(&what, std::fs::read(src))?;
    let text = String::from_utf8_lossy(&pem);
    if text.contains("PRIVATE KEY") {
        return Err(format!(
            "{}: this file holds a private key. Give the certificate only: the key stays on the server",
            what
        ));
    }
    if !text.contains("-----BEGIN CERTIFICATE-----") {
        return Err(format!("{}: no PEM certificate in it", what));
    }
    // As the agent will read it.
    tripvex_common::http::HttpClient::new(Some(src), std::time::Duration::from_secs(1))
        .map_err(|e| format!("{}: not usable: {}", what, e))?;
    Ok(pem)
}

/// Where the kept config does not say what the command line said. Never
/// shows a token.
fn differences(o: &Options, old: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let Some(cfg) = parsed(old) else {
        // Not the parser's message: it quotes the line, which may be the token.
        return vec![
            "WARNING: the kept config is not valid. `tripvex-agent check --config <file>` says why"
                .into(),
        ];
    };
    let trim = |u: &str| u.trim_end_matches('/').to_string();
    if let Some(url) = o.server {
        if !cfg.server.urls.iter().any(|u| trim(u) == trim(url)) {
            out.push(format!(
                "WARNING: --server {} is not in the kept config, which reports to {}",
                url,
                cfg.server.urls.join(", ")
            ));
        }
    }
    if o.token.is_some_and(|t| t != cfg.server.token) {
        out.push("WARNING: the token given is not the one in the kept config".into());
    }
    if let Some(ca) = o.ca_file {
        let trusted = cfg.server.ca_file.and_then(|f| std::fs::read(f).ok());
        if trusted.is_none() || trusted != std::fs::read(ca).ok() {
            out.push(
                "WARNING: the kept config does not trust the certificates in --ca-file".into(),
            );
        }
    }
    if !out.is_empty() {
        out.push(
            "To write a new config from the command line instead, add --replace-config: it resets every other setting, and keeps the old file as a backup"
                .into(),
        );
    }
    out
}

/// What the installed agent will do about a breach.
fn arming_note(cfg: &Config) -> &'static str {
    use crate::config::ArmingMode;
    if cfg.response.action == tripvex_common::ResponseKind::Alert {
        "This host only alerts (response.action = \"alert\")."
    } else if cfg.response.alert_only_days == 0 {
        "This host is armed from the start (response.alert_only_days = 0), unless `tripvex-agent disarm` was run on it."
    } else if cfg.response.arming == ArmingMode::Auto {
        "This host arms by itself after response.alert_only_days (response.arming = \"auto\")."
    } else {
        "A new host only alerts. Once you have reviewed its alerts, arm it with: tripvex-agent arm"
    }
}

pub fn install(o: &Options) -> Result<(), String> {
    if !crate::util::is_admin() {
        return Err("install must be run as root / an elevated Administrator".into());
    }
    let cfg_path = default_config_path();
    let plan = plan_config(o, &cfg_path, tripvex_common::now())?;
    let dest = bin_dest();
    let me = io("locating the running binary", std::env::current_exe())?;
    if let Some(dir) = dest.parent() {
        io(
            "creating the install directory",
            std::fs::create_dir_all(dir),
        )?;
    }
    // Whoever owns the binary can change what root runs. When it is already
    // in place, an older version may have left it with its first owner.
    let root = (0, 0);
    if me != dest {
        place_binary(&me, &dest, root)?;
    } else {
        own_binary(&dest, root)?;
    }
    println!("installed binary: {}", dest.display());

    let cfg_dir = cfg_path.parent().map(Path::to_path_buf).unwrap_or_default();
    io(
        "creating the config directory",
        std::fs::create_dir_all(&cfg_dir),
    )?;
    io(
        "creating the state directory",
        std::fs::create_dir_all(default_state_dir()),
    )?;
    restrict_permissions(&default_state_dir());
    for note in plan.carry_out()? {
        println!("{}", note);
    }
    #[cfg(windows)]
    {
        // SYSTEM and Administrators only: the directory holds the token.
        let _ = cmd_ok(
            "icacls",
            &[
                &cfg_dir.to_string_lossy(),
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
            ],
        );
    }

    let config = Config::load(&cfg_path).and_then(|c| c.validate_for_run().map(|()| c));
    let ready = config.is_ok();
    register_service(&dest, &cfg_path, ready)?;
    if let Ok(c) = config {
        println!("service registered and started.");
        println!("{}", arming_note(&c));
    } else {
        println!(
            "service registered but NOT started: finish {} first, then start it:",
            cfg_path.display()
        );
        println!("  {}", start_hint());
    }
    Ok(())
}

fn start_hint() -> &'static str {
    if cfg!(windows) {
        "schtasks /run /tn TripvexAgent"
    } else if cfg!(target_os = "macos") {
        // The first where it is not loaded yet, the second where it runs.
        "sudo launchctl bootstrap system /Library/LaunchDaemons/com.tripvex.agent.plist || sudo launchctl kickstart -k system/com.tripvex.agent"
    } else if Path::new("/run/systemd/system").exists() {
        "systemctl start tripvex-agent"
    } else {
        "/etc/init.d/tripvex-agent start"
    }
}

/// The packaged units (packaging/tripvex-agent*.service), pointed at this
/// install's binary and config.
#[cfg(any(target_os = "linux", test))]
fn systemd_units(bin: &Path, cfg: &Path) -> [(&'static str, String); 2] {
    let ours = |unit: &str| {
        // A checkout with CRLF line endings must not leak CRs into the unit.
        unit.replace("\r\n", "\n")
            .replace("=/usr/sbin/tripvex-agent ", &format!("={} ", bin.display()))
            .replace(
                " --config /etc/tripvex/agent.toml",
                &format!(" --config {}", cfg.display()),
            )
    };
    [
        (
            "tripvex-agent.service",
            ours(include_str!("../../../packaging/tripvex-agent.service")),
        ),
        (
            "tripvex-agent-boot.service",
            ours(include_str!(
                "../../../packaging/tripvex-agent-boot.service"
            )),
        ),
    ]
}

#[cfg(target_os = "linux")]
const BOOT_SCRIPT: &str = "/etc/init.d/tripvex-agent-boot";

/// What tripvex-agent-boot.service does, for CentOS and RHEL 5 and 6: after
/// the firewall has been loaded (08), before the network comes up (10).
#[cfg(any(target_os = "linux", test))]
fn boot_script(bin: &Path, cfg: &Path) -> String {
    format!(
        r#"#!/bin/sh
# chkconfig: 2345 09 91
# description: Keeps a host that Tripvex isolated cut off while it starts
# On a host that is not isolated it does nothing, nor where the agent, which
# can release the host, is switched off.
case "$1" in
  start)
    ls /etc/rc[2-5].d/S*tripvex-agent >/dev/null 2>&1 || exit 0
    "{bin}" isolate-at-boot --config "{cfg}" ;;
  stop|restart|status) ;;
  *) echo "Usage: $0 start"; exit 2 ;;
esac
"#,
        bin = bin.display(),
        cfg = cfg.display()
    )
}

/// Write an init script that root can run.
#[cfg(target_os = "linux")]
fn write_script(path: &Path, text: &str) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    io("writing the init script", std::fs::write(path, text))?;
    io(
        "setting init script permissions",
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)),
    )
}

/// Run the init script. It waits up to 130 seconds for the agent to stop.
#[cfg(target_os = "linux")]
fn init_script(what: &str) {
    let limit = std::time::Duration::from_secs(150);
    let _ = crate::util::run_cmd("/etc/init.d/tripvex-agent", &[what], limit);
}

#[cfg(target_os = "linux")]
fn register_service(bin: &Path, cfg: &Path, start: bool) -> Result<(), String> {
    if Path::new("/run/systemd/system").exists() {
        for (name, unit) in systemd_units(bin, cfg) {
            io(
                "writing the systemd unit",
                std::fs::write(Path::new("/etc/systemd/system").join(name), unit),
            )?;
        }
        let _ = cmd_ok("systemctl", &["daemon-reload"]);
        if !cmd_ok("systemctl", &["enable", "tripvex-agent"]) {
            return Err("systemctl enable tripvex-agent failed".into());
        }
        if start {
            let _ = cmd_ok("systemctl", &["restart", "tripvex-agent"]);
        }
        return Ok(());
    }
    // SysV init (CentOS 5/6 and other pre-systemd systems).
    let script = format!(
        r#"#!/bin/sh
# chkconfig: 2345 20 80
# description: Tripvex host intrusion detection agent
### BEGIN INIT INFO
# Provides:          tripvex-agent
# Required-Start:    $network $syslog
# Required-Stop:     $network $syslog
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: Tripvex host intrusion detection agent
### END INIT INFO
BIN="{bin}"
CFG="{cfg}"
PIDFILE=/var/run/tripvex-agent.pid
# (Not one that has ended and that nobody has collected yet.)
alive() {{ kill -0 "$1" 2>/dev/null && ! grep -q '^State:.*Z' "/proc/$1/status" 2>/dev/null; }}
running() {{ [ -f "$PIDFILE" ] && alive "$(cat "$PIDFILE")"; }}
case "$1" in
  start)
    if running; then echo "tripvex-agent already running"; exit 0; fi
    nohup "$BIN" run --config "$CFG" >/dev/null 2>&1 &
    echo $! > "$PIDFILE"
    echo "tripvex-agent started"
    ;;
  stop)
    if running; then
      pid=$(cat "$PIDFILE")
      kill "$pid"
      # It first reports that it is being stopped, which takes a while when
      # the server is slow. Until it is gone, no other agent can start.
      n=0
      while [ $n -lt 130 ] && alive "$pid"; do
        [ $n -ne 120 ] || kill -9 "$pid" 2>/dev/null
        n=$((n + 1))
        sleep 1
      done
    fi
    rm -f "$PIDFILE"
    echo "tripvex-agent stopped"
    ;;
  restart) "$0" stop; "$0" start ;;
  status)
    if running; then echo "tripvex-agent is running"; else echo "tripvex-agent is stopped"; exit 3; fi
    ;;
  *) echo "Usage: $0 {{start|stop|restart|status}}"; exit 2 ;;
esac
"#,
        bin = bin.display(),
        cfg = cfg.display()
    );
    write_script(Path::new("/etc/init.d/tripvex-agent"), &script)?;
    let chkconfig = |name: &str| {
        cmd_ok("chkconfig", &["--add", name]) || cmd_ok("/sbin/chkconfig", &["--add", name])
    };
    let with_chkconfig = chkconfig("tripvex-agent");
    if with_chkconfig {
        write_script(Path::new(BOOT_SCRIPT), &boot_script(bin, cfg))?;
        if !chkconfig("tripvex-agent-boot") {
            println!("note: could not register {}: if Tripvex isolates this host and it is restarted, it is on the network until the agent starts", BOOT_SCRIPT);
        }
    }
    let registered = with_chkconfig || cmd_ok("update-rc.d", &["tripvex-agent", "defaults"]);
    if !registered {
        println!("note: could not register the init script automatically; enable /etc/init.d/tripvex-agent for your runlevels");
    }
    if start {
        init_script("restart");
    }
    Ok(())
}

#[cfg(target_os = "macos")]
const PLIST: &str = "/Library/LaunchDaemons/com.tripvex.agent.plist";

#[cfg(target_os = "macos")]
fn launchd_plist(bin: &Path, cfg: &Path) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.tripvex.agent</string>
  <key>ProgramArguments</key>
  <array><string>{}</string><string>run</string><string>--config</string><string>{}</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>/var/log/tripvex-agent.log</string>
</dict>
</plist>
"#,
        bin.display(),
        cfg.display(),
    )
}

#[cfg(target_os = "macos")]
fn register_service(bin: &Path, cfg: &Path, start: bool) -> Result<(), String> {
    let plist = launchd_plist(bin, cfg);
    if !start {
        // As on Linux: it starts at the next boot, or by hand. An agent that
        // is running now goes on with the config it has read.
        return io("writing the launchd plist", std::fs::write(PLIST, plist));
    }
    let _ = cmd_ok("/bin/launchctl", &["bootout", "system/com.tripvex.agent"]);
    io("writing the launchd plist", std::fs::write(PLIST, plist))?;
    if !(cmd_ok("/bin/launchctl", &["bootstrap", "system", PLIST])
        || cmd_ok("/bin/launchctl", &["load", "-w", PLIST]))
    {
        return Err("launchctl could not load the Tripvex launch daemon".into());
    }
    Ok(())
}

#[cfg(windows)]
fn register_service(bin: &Path, cfg: &Path, start: bool) -> Result<(), String> {
    // A boot-time task running as SYSTEM, with the default 72-hour execution
    // limit removed and automatic restart on failure.
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Tripvex host intrusion detection agent</Description></RegistrationInfo>
  <Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <Enabled>true</Enabled>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure>
  </Settings>
  <Actions Context="Author"><Exec><Command>{}</Command><Arguments>run --config "{}"</Arguments></Exec></Actions>
</Task>
"#,
        xml_escape(&bin.to_string_lossy()),
        xml_escape(&cfg.to_string_lossy())
    );
    let mut bytes = vec![0xFF, 0xFE];
    for u in xml.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    let file = std::env::temp_dir().join("tripvex-agent-task.xml");
    io("writing the task definition", std::fs::write(&file, bytes))?;
    let ok = cmd_ok(
        "schtasks",
        &[
            "/create",
            "/tn",
            "TripvexAgent",
            "/xml",
            &file.to_string_lossy(),
            "/f",
        ],
    );
    let _ = std::fs::remove_file(&file);
    if !ok {
        return Err("schtasks could not register the TripvexAgent task".into());
    }
    if start {
        let _ = cmd_ok("schtasks", &["/end", "/tn", "TripvexAgent"]);
        let _ = cmd_ok("schtasks", &["/run", "/tn", "TripvexAgent"]);
    }
    Ok(())
}

#[cfg(windows)]
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn register_service(_bin: &Path, _cfg: &Path, _start: bool) -> Result<(), String> {
    Err("no service manager integration for this platform; run `tripvex-agent run` under your own supervisor".into())
}

pub fn uninstall() -> Result<(), String> {
    if !crate::util::is_admin() {
        return Err("uninstall must be run as root / an elevated Administrator".into());
    }
    #[cfg(target_os = "linux")]
    {
        let _ = cmd_ok("systemctl", &["disable", "--now", "tripvex-agent"]);
        for (name, _) in systemd_units(Path::new(""), Path::new("")) {
            let _ = std::fs::remove_file(Path::new("/etc/systemd/system").join(name));
        }
        let _ = cmd_ok("systemctl", &["daemon-reload"]);
        if Path::new("/etc/init.d/tripvex-agent").exists() {
            init_script("stop");
            let _ = cmd_ok("chkconfig", &["--del", "tripvex-agent"]);
            let _ = cmd_ok("update-rc.d", &["-f", "tripvex-agent", "remove"]);
            let _ = std::fs::remove_file("/etc/init.d/tripvex-agent");
        }
        if Path::new(BOOT_SCRIPT).exists() {
            let _ = cmd_ok("chkconfig", &["--del", "tripvex-agent-boot"])
                || cmd_ok("/sbin/chkconfig", &["--del", "tripvex-agent-boot"]);
            let _ = std::fs::remove_file(BOOT_SCRIPT);
        }
        // Left by an agent that was killed rather than stopped.
        crate::detect::audit::remove_rules();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = cmd_ok("/bin/launchctl", &["bootout", "system/com.tripvex.agent"]);
        let _ = std::fs::remove_file(PLIST);
    }
    #[cfg(windows)]
    {
        let _ = cmd_ok("schtasks", &["/end", "/tn", "TripvexAgent"]);
        let _ = cmd_ok("schtasks", &["/delete", "/tn", "TripvexAgent", "/f"]);
    }
    // Take the decoy credentials back out.
    if let Ok(cfg) = Config::load(&default_config_path()) {
        let mut state = crate::state::State::load(&cfg.agent.state_dir);
        crate::detect::honeytokens::remove_all(&mut state);
        state.save();
    }
    let dest = bin_dest();
    if std::env::current_exe().ok().as_deref() != Some(dest.as_path()) {
        let _ = std::fs::remove_file(&dest);
    }
    println!(
        "service removed. Config ({}) and state ({}) were left in place.",
        default_config_path().display(),
        default_state_dir().display()
    );
    Ok(())
}

#[cfg(test)]
mod unit_tests {
    /// It used to say `false` when the config was not finished at the time of
    /// the install: the agent then never came back after a reboot.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_launch_daemon_starts_at_every_boot() {
        let p = super::launchd_plist(std::path::Path::new("/b"), std::path::Path::new("/c"));
        for k in ["RunAtLoad", "KeepAlive"] {
            assert!(p.contains(&format!("<key>{}</key><true/>", k)), "{}", p);
        }
    }

    #[test]
    fn unit_points_at_the_install() {
        let (bin, cfg) = (
            std::path::Path::new("/usr/local/sbin/tripvex-agent"),
            std::path::Path::new("/srv/agent.toml"),
        );
        let [(name, u), (boot_name, boot)] = super::systemd_units(bin, cfg);
        assert_eq!(name, "tripvex-agent.service");
        assert!(
            u.contains("ExecStart=/usr/local/sbin/tripvex-agent run --config /srv/agent.toml\n")
        );
        assert!(u.contains("Restart=always") && u.contains("OOMScoreAdjust=-900"));
        // The second one runs because the first one asks for it, and in time.
        assert!(u.contains(&format!("\nWants={}\n", boot_name)));
        assert!(boot.contains(
            "ExecStart=/usr/local/sbin/tripvex-agent isolate-at-boot --config /srv/agent.toml\n"
        ));
        assert!(boot.contains("\nDefaultDependencies=no\n"));
        assert!(boot.contains("\nBefore=network-pre.target "));
        for unit in [&u, &boot] {
            assert!(!unit.contains("/usr/sbin/") && !unit.contains("/etc/tripvex/"));
        }
        let script = super::boot_script(bin, cfg);
        assert!(script.contains(
            r#""/usr/local/sbin/tripvex-agent" isolate-at-boot --config "/srv/agent.toml""#
        ));
    }

    /// The Ansible example brings copies of the units.
    #[test]
    fn the_example_units_are_the_packaged_ones() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for name in ["tripvex-agent.service", "tripvex-agent-boot.service"] {
            let of = |d: &str| std::fs::read_to_string(dir.join(d).join(name)).unwrap();
            assert_eq!(of("packaging"), of("examples/ansible/files"), "{}", name);
        }
    }

    /// The configuration part, on files of its own.
    mod config {
        use super::super::*;
        use tripvex_common::ResponseKind;

        const NOW: u64 = 1_800_000_000;
        const URL: &str = "https://tripvex.example.com:8443";
        const TOKEN: &str = "0123456789abcdef0123456789abcdef";
        /// A self-signed certificate made for this test ("test-ca").
        const CA: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIBWTCCAQCgAwIBAgIUAxYGcB1nBaiSW/8u4RDrYfdcUu0wCgYIKoZIzj0EAwIw\n\
EjEQMA4GA1UEAwwHdGVzdC1jYTAgFw0yNjEyMjcxNDUwMDlaGA8yMTI2MTIwMzE0\n\
NTAwOVowEjEQMA4GA1UEAwwHdGVzdC1jYTBZMBMGByqGSM49AgEGCCqGSM49AwEH\n\
A0IABDOTrFOlAKm3AORAM56ESnzIqwMdzFFbdRLtifUWi93AP1hHEv9cfjKly3fA\n\
FbX1NKKL/fu3r3c1T+J4x/LZtb6jMjAwMB0GA1UdDgQWBBRO2fdr5I943fKMuNJx\n\
QITZcF/umjAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCIGoSwwia\n\
pTdMN2BHStSGyfbBdZeZPGnUOwXik4fAiLCPAiBGnYUsZunW6hS/yFYYSYL75kXB\n\
79RL61vySbw266wOXA==\n\
-----END CERTIFICATE-----\n\
";

        struct Host(PathBuf);

        impl Host {
            fn new(name: &str) -> Host {
                let d = std::env::temp_dir().join(format!(
                    "tripvex-inscfg-{}-{}",
                    name,
                    std::process::id()
                ));
                let _ = std::fs::remove_dir_all(&d);
                std::fs::create_dir_all(&d).unwrap();
                Host(d)
            }
            fn path(&self) -> PathBuf {
                self.0.join("agent.toml")
            }
            fn text(&self) -> String {
                std::fs::read_to_string(self.path()).unwrap()
            }
            fn install(&self, o: &Options) -> Result<String, String> {
                let notes = plan_config(o, &self.path(), NOW)?.carry_out()?;
                Ok(notes.join("\n"))
            }
            fn file(&self, name: &str, text: &str) -> PathBuf {
                let p = self.0.join(name);
                std::fs::write(&p, text).unwrap();
                p
            }
            fn backups(&self) -> Vec<PathBuf> {
                let mut v: Vec<_> = std::fs::read_dir(&self.0)
                    .unwrap()
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.to_string_lossy().contains(".bak-"))
                    .collect();
                v.sort();
                v
            }
        }

        impl Drop for Host {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        fn one_line() -> Options<'static> {
            Options {
                server: Some(URL),
                token: Some(TOKEN),
                ..Options::default()
            }
        }

        fn owner_only(p: &Path) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(p).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600, "{}", p.display());
            }
            #[cfg(not(unix))]
            let _ = p;
        }

        #[test]
        fn a_new_host_gets_a_config_for_its_server() {
            let h = Host::new("new");
            h.install(&one_line()).unwrap();
            owner_only(&h.path());
            let c = Config::parse(&h.text()).unwrap();
            assert!(c.validate_for_run().is_ok());
            assert_eq!(c.server.urls, [URL]);
            assert_eq!(c.server.token, TOKEN);
            assert_eq!(c.server.ca_file, None);
            assert!(h.backups().is_empty());
            let alpha = cfg!(any(windows, target_os = "macos"));
            assert_eq!(c.response.action == ResponseKind::Alert, alpha);
        }

        /// The one-line install, run again to upgrade.
        #[test]
        fn installing_again_keeps_every_setting() {
            let h = Host::new("again");
            let mine = format!(
                "# ours\n[server]\nurls = [\"{}/\"]\ntoken = \"{}\"\nca_file = \"/etc/pki/ours.pem\"\n\
                 [response]\naction = \"alert\"\nnever_lock = [\"breakglass\"]\n\
                 [allow]\nprocess_names = [\"backup-agent\"]\n",
                URL, TOKEN
            );
            h.file("agent.toml", &mine);
            for o in [
                one_line(),
                Options::default(),
                // An upgrade without the token at hand, or with only that.
                Options {
                    token: None,
                    ..one_line()
                },
                Options {
                    server: None,
                    ..one_line()
                },
            ] {
                let said = h.install(&o).unwrap();
                assert!(said.contains("kept existing config"), "{}", said);
                assert!(!said.contains("WARNING"), "{}", said);
                assert_eq!(h.text(), mine);
            }
            assert!(h.backups().is_empty());
        }

        #[test]
        fn a_kept_config_that_says_something_else_is_pointed_out() {
            let h = Host::new("differs");
            h.install(&one_line()).unwrap();
            let before = h.text();
            let other = "ffffffffffffffffffffffffffffffff";
            let ca = h.file("ca.pem", CA);
            let said = h
                .install(&Options {
                    server: Some("https://new.example.com"),
                    token: Some(other),
                    ca_file: Some(&ca),
                    ..Options::default()
                })
                .unwrap();
            assert_eq!(said.matches("WARNING").count(), 3, "{}", said);
            assert!(said.contains("--replace-config"));
            assert!(!said.contains(other) && !said.contains(TOKEN), "{}", said);
            assert_eq!(h.text(), before);
            assert!(!h.0.join("server-ca.pem").exists());
            // Nor is a token shown out of a config that cannot be read.
            h.file("agent.toml", &format!("[server]\ntoken = \"{}", TOKEN));
            let said = h.install(&one_line()).unwrap();
            assert!(said.contains("not valid") && !said.contains(TOKEN));
        }

        #[test]
        fn replacing_keeps_the_old_config_for_its_owner_only() {
            let h = Host::new("replace");
            h.file("agent.toml", "[response]\naction = \"alert\"\n");
            let o = Options {
                replace_config: true,
                ..one_line()
            };
            let said = h.install(&o).unwrap();
            assert_eq!(Config::parse(&h.text()).unwrap().server.urls, [URL]);
            let b = h.backups();
            assert_eq!(b, [h.0.join(format!("agent.toml.bak-{}", NOW))]);
            assert!(said.contains("agent.toml.bak-"), "{}", said);
            owner_only(&b[0]);
            assert_eq!(
                std::fs::read_to_string(&b[0]).unwrap(),
                "[response]\naction = \"alert\"\n"
            );
            // A second one in the same second does not overwrite the first.
            h.install(&o).unwrap();
            assert_eq!(h.backups().len(), 2);
            assert!(std::fs::read_to_string(&b[0]).unwrap().contains("alert"));
            // Without a server to write there is nothing to replace it with.
            let before = h.text();
            assert!(h
                .install(&Options {
                    replace_config: true,
                    ..Options::default()
                })
                .is_err());
            assert_eq!(h.text(), before);
        }

        #[test]
        fn plain_http_needs_to_be_asked_for_on_a_new_config_only() {
            let http = |url: &'static str, allow_http| Options {
                server: Some(url),
                allow_http,
                ..one_line()
            };
            let far = "http://tripvex.example.com:8443";
            let h = Host::new("http");
            let e = h.install(&http(far, false)).unwrap_err();
            assert!(e.contains("--allow-http"), "{}", e);
            assert!(!e.contains(TOKEN));
            assert!(!h.path().exists(), "nothing written");
            h.install(&http(far, true)).unwrap();
            // Upgrading that host needs no new flag...
            let said = h.install(&http(far, false)).unwrap();
            assert!(said.contains("kept") && !said.contains("WARNING"));
            // ...writing a new config does.
            let e = h
                .install(&Options {
                    replace_config: true,
                    ..http(far, false)
                })
                .unwrap_err();
            assert!(e.contains("--allow-http"));
            assert!(h.backups().is_empty());
            for near in [
                "http://127.0.0.1:8443",
                "http://localhost:8443",
                "http://[::1]:8443",
            ] {
                let h = Host::new("http-near");
                h.install(&http(near, false)).unwrap();
            }
        }

        #[test]
        fn a_ca_is_copied_beside_the_config() {
            let h = Host::new("ca");
            let ca = h.file("given.pem", CA);
            let o = Options {
                ca_file: Some(&ca),
                ..one_line()
            };
            h.install(&o).unwrap();
            let dest = h.0.join("server-ca.pem");
            assert_eq!(std::fs::read_to_string(&dest).unwrap(), CA);
            let c = Config::parse(&h.text()).unwrap();
            assert_eq!(c.server.ca_file.as_deref(), Some(dest.as_path()));
            // The same again: known, and trusted already.
            let said = h.install(&o).unwrap();
            assert!(!said.contains("WARNING"), "{}", said);
            // Replaced by a config without it: said, as the agent would no
            // longer reach its server.
            let said = h
                .install(&Options {
                    replace_config: true,
                    ..one_line()
                })
                .unwrap();
            assert!(said.contains("WARNING") && said.contains("--ca-file"));
            // Another CA in its place: the first is kept.
            h.file("server-ca.pem", "old");
            h.install(&Options {
                replace_config: true,
                ..o
            })
            .unwrap();
            let kept = h.0.join(format!("server-ca.pem.bak-{}", NOW));
            assert_eq!(std::fs::read_to_string(kept).unwrap(), "old");
        }

        #[test]
        fn only_certificates_are_taken_for_a_ca() {
            let h = Host::new("badca");
            let key = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
            for (text, why) in [
                ("", "no PEM certificate"),
                ("hello", "no PEM certificate"),
                (&format!("{}{}", CA, key)[..], "private key"),
                (
                    "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
                    "not usable",
                ),
            ] {
                if why == "not usable" && !cfg!(feature = "tls") {
                    continue;
                }
                let ca = h.file("bad.pem", text);
                let e = h
                    .install(&Options {
                        ca_file: Some(&ca),
                        ..one_line()
                    })
                    .unwrap_err();
                assert!(e.contains(why), "{}: {}", why, e);
                assert!(!h.path().exists() && !h.0.join("server-ca.pem").exists());
            }
            assert!(h
                .install(&Options {
                    ca_file: Some(&h.0.join("missing.pem")),
                    ..one_line()
                })
                .is_err());
        }

        #[test]
        fn a_supplied_config_replaces_a_different_one_with_a_backup() {
            let h = Host::new("supplied");
            let src = h.file("mine.toml", "[response]\naction = \"alert\"\n");
            let o = Options {
                config: Some(&src),
                // From the environment, perhaps.
                token: Some(TOKEN),
                ..Options::default()
            };
            h.install(&o).unwrap();
            owner_only(&h.path());
            let said = h.install(&o).unwrap();
            assert!(said.contains("unchanged"), "{}", said);
            assert!(h.backups().is_empty());
            h.file("mine.toml", "[response]\naction = \"shutdown\"\n");
            h.install(&o).unwrap();
            assert!(h.text().contains("shutdown"));
            assert_eq!(h.backups().len(), 1);
            owner_only(&h.backups()[0]);
            // One that does not parse changes nothing.
            h.file("mine.toml", "[response]\naction = \"explode\"\n");
            assert!(h.install(&o).is_err());
            assert!(h.text().contains("shutdown"));
            // The installed file itself.
            let p = h.path();
            let said = h
                .install(&Options {
                    config: Some(&p),
                    ..Options::default()
                })
                .unwrap();
            assert!(said.contains("unchanged"));
        }

        #[test]
        fn a_new_config_takes_only_a_usable_url_and_token() {
            let h = Host::new("bad");
            for (url, token) in [
                (URL, "short"),
                (URL, "0123456789abcdef0123\"\nx = \"1"),
                (URL, "0123456789abcdef01234567\r"),
                ("ftp://tripvex.example.com", TOKEN),
                ("https://tripvex.example.com/\"]\n", TOKEN),
                ("https://tripvex.example.com /", TOKEN),
            ] {
                let o = Options {
                    server: Some(url),
                    token: Some(token),
                    ..Options::default()
                };
                assert!(h.install(&o).is_err(), "{:?} {:?}", url, token);
                assert!(!h.path().exists());
            }
            for o in [
                Options {
                    token: None,
                    ..one_line()
                },
                Options {
                    server: None,
                    ..one_line()
                },
            ] {
                assert!(h.install(&o).unwrap_err().contains("--token"));
            }
            // Neither: the starter config, to be filled in.
            h.install(&Options::default()).unwrap();
            assert!(h.text().contains("CHANGE-ME"));
        }
    }

    #[cfg(unix)]
    mod placing {
        use super::super::{own_binary, place_binary};
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::path::PathBuf;

        fn dir(name: &str) -> PathBuf {
            let d = std::env::temp_dir().join(format!(
                "tripvex-install-{}-{}",
                name,
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            d
        }

        /// Whoever runs the tests: the only owner they can always set.
        fn me(d: &std::path::Path) -> (u32, u32) {
            let probe = d.join("probe");
            std::fs::write(&probe, b"").unwrap();
            let m = std::fs::metadata(&probe).unwrap();
            (m.uid(), m.gid())
        }

        #[test]
        fn the_binary_is_a_new_file_that_only_its_owner_can_write() {
            let d = dir("new-file");
            let (src, dest) = (d.join("download"), d.join("tripvex-agent"));
            std::fs::write(&src, b"new version").unwrap();
            std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o666)).unwrap();
            std::fs::write(&dest, b"old version").unwrap();
            // Left behind by an install that was interrupted.
            std::fs::write(d.join("tripvex-agent.new"), b"half").unwrap();
            let owner = me(&d);
            place_binary(&src, &dest, owner).unwrap();
            let m = std::fs::metadata(&dest).unwrap();
            assert_eq!(std::fs::read(&dest).unwrap(), b"new version");
            assert_eq!(m.mode() & 0o7777, 0o755);
            assert_eq!((m.uid(), m.gid()), owner);
            assert!(!d.join("tripvex-agent.new").exists());
            std::fs::remove_dir_all(&d).unwrap();
        }

        #[test]
        fn an_owner_that_cannot_be_set_stops_the_install() {
            let d = dir("owner");
            let (src, dest) = (d.join("download"), d.join("tripvex-agent"));
            std::fs::write(&src, b"new version").unwrap();
            std::fs::write(&dest, b"old version").unwrap();
            if me(&d).0 == 0 {
                // Root can: a file of another user's becomes root's.
                std::os::unix::fs::chown(&src, Some(12345), Some(12345)).unwrap();
                place_binary(&src, &dest, (0, 0)).unwrap();
                let m = std::fs::metadata(&dest).unwrap();
                assert_eq!((m.uid(), m.gid()), (0, 0));
                std::os::unix::fs::chown(&dest, Some(12345), Some(12345)).unwrap();
                own_binary(&dest, (0, 0)).unwrap();
                assert_eq!(std::fs::metadata(&dest).unwrap().uid(), 0);
            } else {
                let e = place_binary(&src, &dest, (0, 0)).unwrap_err();
                assert!(e.contains("making root the owner"), "{}", e);
                // What was installed is untouched, and nothing is left over.
                assert_eq!(std::fs::read(&dest).unwrap(), b"old version");
                assert!(!d.join("tripvex-agent.new").exists());
            }
            std::fs::remove_dir_all(&d).unwrap();
        }
    }
}
