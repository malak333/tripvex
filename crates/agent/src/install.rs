//! `tripvex-agent install` / `uninstall`: copy the binary into place, write a
//! starter config, and register a boot-time service with the native service
//! manager (systemd, SysV init, launchd, or the Windows Task Scheduler).

use crate::config::{default_config_path, default_state_dir, EXAMPLE};
use crate::util::{cmd_ok, restrict_permissions};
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

pub fn install(
    config_src: Option<&Path>,
    server: Option<&str>,
    token: Option<&str>,
) -> Result<(), String> {
    if !crate::util::is_admin() {
        return Err("install must be run as root / an elevated Administrator".into());
    }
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

    let cfg_path = default_config_path();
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
    if let Some(src) = config_src {
        let text = io("reading the supplied config", std::fs::read_to_string(src))?;
        crate::config::Config::parse(&text).map_err(|e| format!("{}: {}", src.display(), e))?;
        io(
            "writing the config",
            crate::util::write_private(&cfg_path, text.as_bytes()),
        )?;
        println!("installed config: {}", cfg_path.display());
    } else if let (Some(url), Some(tok)) = (server, token) {
        // One-command install: everything else keeps its default.
        tripvex_common::http::parse_url(url).map_err(|e| format!("--server: {}", e))?;
        if tok.len() < 24 || tok.contains(['"', '\\', '\n']) {
            return Err("--token must be the token printed by `tripvex-server gen-token`".into());
        }
        let text = EXAMPLE
            .replace(
                "urls = [\"https://tripvex.example.com:8443\"]",
                &format!("urls = [\"{}\"]", url.replace('"', "")),
            )
            .replace("token = \"CHANGE-ME\"", &format!("token = \"{}\"", tok));
        crate::config::Config::parse(&text)?;
        io(
            "writing the config",
            crate::util::write_private(&cfg_path, text.as_bytes()),
        )?;
        println!("wrote config: {}", cfg_path.display());
    } else if server.is_some() || token.is_some() {
        return Err("install needs both --server and --token (or neither)".into());
    } else if !cfg_path.exists() {
        io(
            "writing the starter config",
            crate::util::write_private(&cfg_path, EXAMPLE.as_bytes()),
        )?;
        println!(
            "wrote starter config: {} (edit server.urls and server.token)",
            cfg_path.display()
        );
    } else {
        println!("kept existing config: {}", cfg_path.display());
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

    let ready = crate::config::Config::load(&cfg_path)
        .and_then(|c| c.validate_for_run())
        .is_ok();
    register_service(&dest, &cfg_path, ready)?;
    if ready {
        println!("service registered and started.");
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
        "sudo launchctl kickstart -k system/com.tripvex.agent"
    } else if Path::new("/run/systemd/system").exists() {
        "systemctl start tripvex-agent"
    } else {
        "/etc/init.d/tripvex-agent start"
    }
}

/// The packaged unit (packaging/tripvex-agent.service), pointed at this
/// install's binary and config.
#[cfg(any(target_os = "linux", test))]
fn systemd_unit(bin: &Path, cfg: &Path) -> String {
    const UNIT: &str = include_str!("../../../packaging/tripvex-agent.service");
    // A checkout with CRLF line endings must not leak CRs into the unit.
    UNIT.replace("\r\n", "\n").replace(
        "/usr/sbin/tripvex-agent run --config /etc/tripvex/agent.toml",
        &format!("{} run --config {}", bin.display(), cfg.display()),
    )
}

#[cfg(target_os = "linux")]
fn register_service(bin: &Path, cfg: &Path, start: bool) -> Result<(), String> {
    if Path::new("/run/systemd/system").exists() {
        let unit = systemd_unit(bin, cfg);
        io(
            "writing the systemd unit",
            std::fs::write("/etc/systemd/system/tripvex-agent.service", unit),
        )?;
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
running() {{ [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; }}
case "$1" in
  start)
    if running; then echo "tripvex-agent already running"; exit 0; fi
    nohup "$BIN" run --config "$CFG" >/dev/null 2>&1 &
    echo $! > "$PIDFILE"
    echo "tripvex-agent started"
    ;;
  stop)
    if running; then kill "$(cat "$PIDFILE")"; fi
    rm -f "$PIDFILE"
    echo "tripvex-agent stopped"
    ;;
  restart) "$0" stop; sleep 1; "$0" start ;;
  status)
    if running; then echo "tripvex-agent is running"; else echo "tripvex-agent is stopped"; exit 3; fi
    ;;
  *) echo "Usage: $0 {{start|stop|restart|status}}"; exit 2 ;;
esac
"#,
        bin = bin.display(),
        cfg = cfg.display()
    );
    let path = Path::new("/etc/init.d/tripvex-agent");
    io("writing the init script", std::fs::write(path, script))?;
    {
        use std::os::unix::fs::PermissionsExt;
        io(
            "setting init script permissions",
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)),
        )?;
    }
    let registered = (cmd_ok("chkconfig", &["--add", "tripvex-agent"])
        || cmd_ok("/sbin/chkconfig", &["--add", "tripvex-agent"]))
        || cmd_ok("update-rc.d", &["tripvex-agent", "defaults"]);
    if !registered {
        println!("note: could not register the init script automatically; enable /etc/init.d/tripvex-agent for your runlevels");
    }
    if start {
        let _ = cmd_ok("/etc/init.d/tripvex-agent", &["restart"]);
    }
    Ok(())
}

#[cfg(target_os = "macos")]
const PLIST: &str = "/Library/LaunchDaemons/com.tripvex.agent.plist";

#[cfg(target_os = "macos")]
fn register_service(bin: &Path, cfg: &Path, start: bool) -> Result<(), String> {
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.tripvex.agent</string>
  <key>ProgramArguments</key>
  <array><string>{}</string><string>run</string><string>--config</string><string>{}</string></array>
  <key>RunAtLoad</key><{}/>
  <key>KeepAlive</key><{}/>
  <key>StandardErrorPath</key><string>/var/log/tripvex-agent.log</string>
</dict>
</plist>
"#,
        bin.display(),
        cfg.display(),
        if start { "true" } else { "false" },
        if start { "true" } else { "false" },
    );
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
        let _ = std::fs::remove_file("/etc/systemd/system/tripvex-agent.service");
        let _ = cmd_ok("systemctl", &["daemon-reload"]);
        if Path::new("/etc/init.d/tripvex-agent").exists() {
            let _ = cmd_ok("/etc/init.d/tripvex-agent", &["stop"]);
            let _ = cmd_ok("chkconfig", &["--del", "tripvex-agent"]);
            let _ = cmd_ok("update-rc.d", &["-f", "tripvex-agent", "remove"]);
            let _ = std::fs::remove_file("/etc/init.d/tripvex-agent");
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
    if let Ok(cfg) = crate::config::Config::load(&default_config_path()) {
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
    #[test]
    fn unit_points_at_the_install() {
        let u = super::systemd_unit(
            std::path::Path::new("/usr/local/sbin/tripvex-agent"),
            std::path::Path::new("/etc/tripvex/agent.toml"),
        );
        assert!(u.contains(
            "ExecStart=/usr/local/sbin/tripvex-agent run --config /etc/tripvex/agent.toml\n"
        ));
        assert!(u.contains("Restart=always") && u.contains("OOMScoreAdjust=-900"));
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
