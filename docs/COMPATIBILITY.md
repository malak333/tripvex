# What stays compatible

What you can rely on from one version to the next, how to upgrade, and how to
go back. This is the promise for **1.0 and later**. Versions before 1.0 aim
for the same and say so in the [changelog](../CHANGELOG.md) where they don't.

Versions are `MAJOR.MINOR.PATCH`:

| Change | What it may bring | What you have to do |
|---|---|---|
| Patch (1.2.3 to 1.2.4) | Fixes only. No new setting is needed, no rule becomes stricter, the database layout stays the same | Install it |
| Minor (1.2 to 1.3) | New features, settings, rules and API fields. The database layout may change | Read the changelog, back up the server, upgrade the server first |
| Major (1.x to 2.0) | Anything listed below may change, with instructions | Plan it |

## Agents and servers of different versions

**Upgrade the server first, then the agents.**

- A server works with agents of its own minor version and of the one before:
  a 1.3 server with 1.2 and 1.3 agents. You have a whole minor version's time
  to roll the agents out.
- Older agents of the same major version normally keep reporting too, but
  nobody tests it.
- An agent that is newer than its server is not supported. It will usually
  report; what the server doesn't know yet is ignored or refused.
- With several servers on one PostgreSQL database, old and new servers may
  run side by side while you restart them one after another, not for days.

What an agent sends and what the server answers (the three calls, the
heartbeat, enrollment, commands, and how they are signed) only gains optional
fields within a major version. Both sides ignore fields they don't know.

## Configuration files

- A config file that works keeps working, with the same meaning, through
  every minor version. If a default changes, a file that relied on the old
  default is treated as before, or the changelog says so under "Changed" and
  the program says so at start.
- A host that isolates today still does after an upgrade, and one that only
  alerts still only alerts.
- An unknown setting is an error, on purpose: a typing mistake in a security
  setting must not pass unseen. So **going back** to an older version means
  taking out the settings that are newer than it. `tripvex-server
  check-config` and `tripvex-agent check --config /etc/tripvex/agent.toml` name
  them (without `--config`, `check` before 0.5 hides the error).
- Upgrades never change your config files, and ask nothing. The new example is
  next to yours as `.rpmnew` (rpm), or in `/usr/share/tripvex-agent` and
  `/usr/share/tripvex-server` (deb).

## HTTP API

Everything under `/api/v1/` that [API.md](API.md) describes: paths, parameters
and fields stay, with their meaning. New fields, new optional parameters and
new values in lists (a new rule, a new response) can appear in any minor
version, so ignore what you don't know. The same goes for the names of metrics
on `/metrics` and the fields of the `webhook` notifier.

The dashboard's look, log messages and the text of alerts are not part of the
promise. Don't parse them.

## Rules and severities

- A rule's id (`honeytoken.tripped`) is never reused for something else. A
  rule that is renamed or removed is announced one minor version ahead.
- Severity decides whether a host is cut off. A rule is only **raised to
  critical**, or added as critical, in a minor version, and the changelog
  lists it on its own line. It never happens in a patch version.
- Lowering a severity and fixing a false alarm can happen in any version.
- What exactly makes a rule fire does change: that is what detection work is.
  Test new versions on a few hosts first.

## Database

- The server upgrades its database by itself when it starts. Any version can
  upgrade from every earlier public release, without steps in between.
- Within a minor version the layout doesn't change, so you can go back and
  forth between its patch versions.
- An older server **refuses to start** on a database that a newer one has
  changed ("the database schema is version ..."). It doesn't guess.

### Going back to an older version

1. Before every upgrade, take a backup, and keep a copy of
   `/etc/tripvex`: `sudo -u tripvex tripvex-server backup --to <file>` for
   SQLite, `pg_dump` for PostgreSQL.
2. To go back within the same minor version: install the older version
   (`install.sh server --version <vX.Y.Z>`). Done.
3. To go back across minor versions: stop the server, put the backup from
   before the upgrade back as [OPERATIONS.md](OPERATIONS.md) describes, take
   out settings the older version doesn't know, then install and start the
   older version. What was recorded since the backup is gone, and agents that
   joined since have to join again.
4. Agents: take newer settings out of `agent.toml`, then run `install.sh
   agent --version <vX.Y.Z>` **without** `--server`, or install the older
   package. (Agents before 0.5.0 overwrite `agent.toml` when they are given
   `--server`; the script stops you.) Versions before 0.5.0 also arm by
   themselves: set `response.action = "alert"` first on hosts you never armed.

## Platforms

- **Inside the promise:** the agent on Linux (x86_64, i686, arm64), and the
  server on Linux (x86_64, arm64), as listed in [PLATFORMS.md](PLATFORMS.md).
  Support for a distribution or kernel is only dropped in a minor version,
  announced one minor version ahead.
- **Outside it:** the agent on macOS and Windows. They are alpha: settings,
  behaviour and support can change in any version, and they only alert unless
  you change that. The server on macOS is for trying things out.

## Deprecation

Something that is going away is marked in the changelog under "Deprecated",
keeps working for at least the next minor version and at least three months,
and the program warns at start while you still use it. Settings and API fields
are only removed in a major version. A security problem can force a shorter
way; then the changelog says why.

## What is tested, and what is not

| | |
|---|---|
| The last release's agent against the new server | On every change, end to end: joining, a test alert, a tripped decoy, a stop (CI, "The previous release's agent with this server"). Now: the 0.6.5 agent |
| Upgrading the database from the first release's layout | On every change, on SQLite, with a small made-up database. From the last release's layout: on SQLite and PostgreSQL, with what a server of that release wrote (see "Upgrading from the last release" below) |
| Config files | The two example files of the current version are parsed on every change. The last release's example server config, and an agent config its installer wrote, are used unchanged by the new version (0.6.5). Other settings from older versions are not tested: run `check-config` and `tripvex-agent check` after an upgrade |
| Upgrading from the last release and going back, on SQLite and on PostgreSQL | On every change (`scripts/upgrade-e2e.sh`, now from 0.6.5): the server first, then the agents by running the installer again, then both back to the old version with the database copy from before the upgrade. Incidents, verdicts, users and the audit log are compared; hosts that were armed stay armed. On Linux with the plain binaries and an init script |
| Two servers of the **same** version on one PostgreSQL database | On every change |
| Losing one of two servers, and losing the PostgreSQL primary with a synchronous standby | On every change (`scripts/ha-e2e.sh`): no acknowledged alert is lost, every notification is sent at least once, and the servers recover without a restart |
| Two servers whose clocks are four minutes apart | On every change (`scripts/clock-e2e.sh`): no false report of a silent host, no notification sent twice, and a killed agent is reported |
| A database whose clock jumps by four minutes, ahead and back | In the same test: no false report of a silent host, no notification held back, and a killed agent is reported |
| The database's disk is full, on SQLite and PostgreSQL | On every change (`scripts/full-disk-e2e.sh`): `/readyz` answers 503 and the log says why; with room again the server is ready without a restart |
| Old and new servers side by side during a rolling upgrade | Not automated |
| An upgrade or return with the `.deb` and `.rpm` packages, under systemd, on Windows or macOS, or with a large database | Not automated. Rehearse it on a copy first |
| Agents more than one minor version behind | Not tested |
