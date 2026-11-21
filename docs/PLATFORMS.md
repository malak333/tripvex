# Platforms

## Agent builds

| Target | Covers | Built by CI |
|---|---|---|
| `x86_64-unknown-linux-musl` | 64-bit Linux, CentOS/RHEL 5 through current, Ubuntu LTS | yes |
| `i686-unknown-linux-musl` | 32-bit Linux, including 32-bit CentOS 5 | yes |
| `aarch64-unknown-linux-musl` | ARM64 Linux | yes |
| `aarch64-apple-darwin` | macOS on Apple silicon | yes |
| `x86_64-pc-windows-msvc` | Windows 10 / 11, Server 2016+ | yes |
| `x86_64-win7-windows-msvc` | 64-bit Windows 7 / 8 / 8.1, Server 2008 R2 / 2012 | yes |
| `i686-win7-windows-msvc` | 32-bit Windows 7 / 8 / 8.1 | yes |

The Linux binaries are fully static (musl): no glibc, no OpenSSL, nothing to
install. TLS uses rustls with its own root certificates, so HTTPS works on
systems whose own TLS stack is long obsolete.

The Windows 7 targets are Rust tier-3 targets. They are built on a nightly
toolchain with the standard library compiled from source
(`-Z build-std=std,panic_abort`), because stable Rust dropped Windows 7 in
1.78.

Tagging `vX.Y.Z` makes CI publish every binary with a `SHA256SUMS` file as a
GitHub release.

## What has actually been exercised

Be clear-eyed about this table before relying on a platform.

| Platform | What was run | What was not |
|---|---|---|
| macOS (Apple silicon) | Live agent and server on a real machine: detection, honeytoken read detection, three-call delivery, notifications, dead-man switch, clean-stop alert. Response in dry-run | Real isolation (`pf`) and real shutdown; `install` as a launch daemon |
| Ubuntu 24.04 LTS (arm64 container) | One-command `install`, SysV service start, single-instance lock, honeytokens, high-certainty filtering, admin-group detection, **real** network isolation (iptables), account lock, `release`, and a **real** shutdown that powered the container off | systemd unit start (no systemd in the container); nftables-only path; a real VM or bare-metal host |
| CentOS 5.11 userland, glibc 2.5 (x86_64 container) | Both the x86_64 and i686 static binaries: start-up, detection, file integrity, TLS to a public HTTPS site, alert-only logic | **A real 2.6.18 kernel.** The container ran on a modern kernel. The binaries avoid newer syscalls by design (static musl falls back for `socket`/`pipe2`/`accept4` flags; shutdown uses the `reboot` syscall directly), but this is unverified until run on a real CentOS 5 machine or VM |
| Windows 10+ (`x86_64-pc-windows-msvc`) | Built, unit-tested and linted on Windows in CI; the binary ran `version` and a full `check` pass (process snapshot, listeners, sessions) on a Windows Server runner | Event-log rules against real events, `install` (scheduled task), isolation (Windows Firewall), shutdown, account lock |
| Windows 7 (`*-win7-windows-msvc`) | Built in CI; both binaries ran `version` and `check` on a modern Windows runner | Anything on an actual Windows 7 machine |

Before production use on Windows or on a real CentOS 5 kernel, run
`excubitor-agent check`, `test-alert`, and a `dry_run = true` rehearsal there.

## Platform notes

- **CentOS 5 / 6**: no systemd; `install` writes `/etc/init.d/excubitor-agent`
  and registers it with `chkconfig`.
- **Linux isolation** uses `iptables` + `ip6tables` in a dedicated
  `EXCUBITOR_ISOLATE` chain; falls back to an `nftables` table, then to
  taking interfaces down.
- **macOS isolation** loads a `pf` ruleset; `release` reloads `/etc/pf.conf`.
- **Windows isolation** exports the firewall policy, disables existing rules,
  and sets block-in / block-out with an allow rule for the server; `release`
  re-imports the saved policy.
- **Windows event-log rules** need the default Security auditing of logon
  events. Account lock on Windows disables the account but does not log off
  an existing session; isolation cuts its network path.
- **Honeytoken read detection** needs access times: not available on
  `noatime` mounts or, by default, on Windows.
- **The server** is supported on Linux and macOS.
