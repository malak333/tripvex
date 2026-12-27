# Changelog

All notable changes to Tripvex. Each version links to its GitHub release,
which has the binaries, packages and `SHA256SUMS`.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- Test lab: the dry-run scenario failed at times because it read the incident
  before the agent's last call; releasing the Windows VM could hang the run for
  good; cleanup steps stopped halfway and left test files and processes
  behind; and the agent's configuration, which holds the agent token, was
  readable by every user of the lab VMs. For a lab provisioned earlier, run
  `chmod 600 /opt/tvx/agent.toml` on each Linux target.

## [0.4.4] - 2026-12-26

### Fixed

- `fim.pam` was high for the temporary files package tools put in `/etc/pam.d`
  for a moment (`sudo.dpkg-new`, and `common-auth.pam-new` from Debian's
  `pam-auth-update`), so a routine `sudo` update isolated hosts set to contain
  at high. Those files, and the versions package tools set aside (`.rpmnew`,
  `.pacnew`), are now reported at medium, unless another file in the directory
  mentions them. A changed PAM file is still high.
- `kernel.module_hidden` (extended profile) took modules unloaded while auditd
  was stopped for hidden ones, where the agent reads auditd's log (CentOS 6
  and 7). Shutting down CentOS 6 stops auditd and then unloads the firewall's
  modules, so the host was isolated at its next start. A module that goes
  missing while audit is interrupted is now reported at medium; otherwise it
  is still critical.
- On macOS, `install` left `/usr/local/sbin/tripvex-agent` owned by the user
  who had downloaded it, although root runs it: any program of that user could
  replace it and become root. The installed binary now always belongs to root,
  and `install` stops if it cannot make it so. On a Mac with an earlier
  version, run `sudo chown root:wheel /usr/local/sbin/tripvex-agent` or
  install again.
- On Windows, a host isolated a second time before it was released (a new
  critical finding after `response.cooldown_secs`) saved the isolated firewall
  policy over the original, so `release` reported success and left the host
  cut off. The original policy is now kept until it is restored. A release that
  could not restore it says so and can be tried again; for a backup that an
  earlier version overwrote, it says how to reconnect the host.
- The Windows agent did not start on a Windows without the Visual C++ runtime,
  such as a fresh install: it exited with 0xC0000135 and no message, and so
  did `install`. The runtime is now built into the `.exe`.
- `fim.ld_preload` was high for the temporary file a libc upgrade puts in
  `/etc/ld.so.conf.d` for a moment (`x86_64-linux-gnu.conf.dpkg-new`), so a
  routine `apt upgrade` isolated hosts set to contain at high. Files there
  that no `include` in `ld.so.conf` matches are now reported at medium: the
  linker does not read them. A file it does read is still high.

## [0.4.3] - 2026-12-25

### Added

- `install.sh`: one-command install of the agent or server from a GitHub
  release, checked against its `SHA256SUMS`.
- `CONTRIBUTING.md`, this changelog, and issue and pull request templates.
- Release automation: the Release PR workflow (`scripts/release.sh`)
  bumps the version and rolls this changelog forward, and merging it tags
  and publishes the release, with this changelog's section as its notes.
- `THIRD_PARTY_NOTICES.md`: the licenses of every crate in the binaries.
- CI checks dependencies with cargo-deny (advisories, licenses, banned
  crates, sources); CodeQL and weekly mutation testing workflows.
- README showcases: five real runs (code run through a web app, a fleet-wide
  account lockout, a backdoor grouped across three hosts, a stolen decoy AWS
  key, and release from the Agents tab).
- `examples/`: configurations for a small fleet, PostgreSQL HA and an
  alert-only rollout, and agent deployment with Puppet and Ansible.
- `docs/GETTING-STARTED.md`, `docs/FAQ.md`, `DISCLAIMER.md` and `AGENTS.md`
  (instructions for coding agents).
- Test lab: Debian 12 and 13, Fedora 45 and Arch Linux targets on Hyper-V.
  Agent 0.4.2 passed every on-host scenario on Debian and Arch; on Fedora, the
  three that need kernel audit are skipped (see below).

### Changed

- README: the Linux agent is marked stable and the macOS and Windows agents
  alpha, and a new Known gaps section lists what is untested or not built.
- Docs: Debian 12 and 13, Fedora and Arch are listed as tested. On Fedora the
  default audit rule `-a task,never` stops the kernel events the agent uses
  (ptrace, very short-lived listeners and modules); `docs/RULES.md` says how
  to remove it.
- The server reads PEM CA files with `rustls-pki-types` instead of the
  unmaintained `rustls-pemfile` (RUSTSEC-2025-0134).
- Dependencies: rustls 0.23.49, tokio 1.54.2, serde 1.0.230 and postgres
  0.19.15. TLS still uses the ring crypto provider, which rustls now marks
  deprecated because it has no post-quantum key exchange. TLS connections now
  agree their keys with P-384 instead of X25519. Agents and servers on 0.4.2
  and 0.4.3 still connect to each other; a 0.4.2 agent takes one more round
  trip per connection to a 0.4.3 server.
- Dependencies: sha2 0.11 and hmac 0.13. Request signatures and file hashes
  are the same as before, so old and new agents and servers work together.
- Dependencies: toml 1.2 (existing configuration files read the same),
  tower-http 0.7 and, on Windows, windows-sys 0.61. The server container image
  is built with Rust 1.99.

### Fixed

- A package upgrade could cut a host off the network with the default
  settings. Two causes:
  - `fim.sudoers` was critical for the temporary files dpkg puts in
    `/etc/sudoers.d` for a moment (`README.dpkg-new`). sudo does not read files
    whose names contain a dot or end in `~` (also `.rpmnew`, `.rpmsave` and
    editor backups); they are now reported at medium, unless an `@include`
    could make sudo read them.
  - `proc.service_shell` took a package's own script for the web server it is
    named after (`nginx-common.postinst`). Shell scripts are no longer counted
    as the service, unless listed in `detect.service_names`.
- `log.truncated` no longer reports a deleted journal when journald archives a
  file on btrfs (the default on Fedora, common on Arch), where it replaces the
  file with a complete copy.
- On hosts with an old iptables (before 1.4.11, such as CentOS 5 and 6) an
  isolated host was isolated again on every pass, adding another copy of the
  same firewall rule each time. The agent now reads the rule listing that every
  iptables has, and removes the copies
  ([#12](https://github.com/malak333/tripvex/pull/12)).

### Removed

- The `tripvex_notifications_grouped_total` metric: grouping no longer holds
  back notifications, so there is nothing to count. Remove it from Prometheus
  alerts and dashboards.

### Security

- Agent: `log.cleared` no longer contains a host because of words on a command
  line. Any local user, or a remote client of a service that shows client text
  in its process title (PostgreSQL), could cut a host off the network on any
  OS. It now fires only on the events Windows writes when a log was really
  cleared. The commands themselves raise the new `log.clear_attempt`, only on
  Windows and only from `wevtutil`, `wmic`, `cmd` or PowerShell. It is high, so
  it contains a host only if you lowered `response.min_severity` to high. If
  you have an override for `log.cleared`, add the same one for
  `log.clear_attempt` before upgrading.
- Agent: `proc.ransomware_prep` (extended profile) had the same flaw. It is
  critical only when the Windows tool itself runs from its system folder, high
  when a Windows shell has the command on its command line, and ignores the
  words in any other program. It now applies only on Windows.
- Server: every incident now notifies, even when it joins a cross-host group.
  One compromised agent could open a group first and keep the alerts of other
  hosts under attack from being sent. Expect alerts from every host, plus the
  summaries at `correlation.notify_at_hosts`, during an attack on many hosts.
  Restarting or upgrading agents does the same: each host reports
  `agent.stopped` (medium), which is two messages per host with the default
  notifier settings. See `docs/OPERATIONS.md`, section 6.

## [0.4.2] - 2026-12-13

### Added

- The Tripvex logo in the dashboard header and as its favicon, with brand
  files in `docs/brand`
  ([#27](https://github.com/malak333/tripvex/pull/27)).

### Changed

- Licensed under MIT OR Apache-2.0, at your option
  ([#26](https://github.com/malak333/tripvex/pull/26)).

## [0.4.1] - 2026-12-13

### Added

- Dashboard **Agents** tab: each host's server connection, breach and
  isolation status, with a release button
  ([#24](https://github.com/malak333/tripvex/pull/24)).

## [0.4.0] - 2026-12-13

### Added

- **Release host** button in the dashboard's incident view. The isolated
  agent picks up the signed release in its next heartbeat answer and reports
  what it reconnected and unlocked
  ([#19](https://github.com/malak333/tripvex/pull/19)).
- AI analysis with a Claude or ChatGPT key, set from the dashboard
  ([#22](https://github.com/malak333/tripvex/pull/22)).

### Changed

- Account changes made by allowed configuration management (Puppet, Chef,
  Ansible, Salt) are excused like its file changes
  ([#21](https://github.com/malak333/tripvex/pull/21)).

### Security

- Closed four resource and access findings
  ([#20](https://github.com/malak333/tripvex/pull/20)).

## [0.3.1] - 2026-12-06

### Changed

- While a host is isolated, `isolate_allow` hosts reach only the TCP ports in
  `isolate_allow_ports` (default `[22]`, SSH), not every port
  ([#17](https://github.com/malak333/tripvex/pull/17)).
- Production hardening for a single server on SQLite, with a GCP deployment
  ([#16](https://github.com/malak333/tripvex/pull/16)).

## [0.3.0] - 2026-12-04

The first published release.

### Added

- The agent, the server and the shared signed wire protocol, with three API
  calls per incident (`detected`, `evidence`, `action`)
  ([#1](https://github.com/malak333/tripvex/pull/1)).
- Production-ready Linux support: packages, hardened systemd units, isolation
  with iptables or nftables, shutdown, release
  ([#3](https://github.com/malak333/tripvex/pull/3)).
- A multi-VM test lab for breach-response scenarios, with extended rule
  coverage ([#5](https://github.com/malak333/tripvex/pull/5),
  [#6](https://github.com/malak333/tripvex/pull/6)).
- Logins from journald, real-time listeners, module loads and ptrace from
  kernel audit, and support for old kernels back to 2.6.18
  ([#8](https://github.com/malak333/tripvex/pull/8),
  [#10](https://github.com/malak333/tripvex/pull/10)).
- `allow.config_management`, which tells configuration management's file
  changes apart from an attacker's
  ([#11](https://github.com/malak333/tripvex/pull/11)).
- Enrollment approval and `admin_networks`
  ([#13](https://github.com/malak333/tripvex/pull/13)).

### Fixed

- Isolation keeps DHCP working, release keeps network cards that appear late,
  and the DNS decoy listener is tested over UDP
  ([#7](https://github.com/malak333/tripvex/pull/7),
  [#9](https://github.com/malak333/tripvex/pull/9)).

[Unreleased]: https://github.com/malak333/tripvex/compare/v0.4.4...HEAD
[0.4.4]: https://github.com/malak333/tripvex/compare/v0.4.3...v0.4.4
[0.4.3]: https://github.com/malak333/tripvex/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/malak333/tripvex/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/malak333/tripvex/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/malak333/tripvex/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/malak333/tripvex/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/malak333/tripvex/releases/tag/v0.3.0
