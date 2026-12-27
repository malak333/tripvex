# The soak: measuring false alarms on real hosts

Tests show that Tripvex catches what it should. They can't show how often it
is wrong on machines that do real work for weeks. This page says how that is
measured, what counts as passing, and what came out. Do the same on your own
hosts before you arm them: your software is not ours.

**Status: not run yet.** Until the table at the end has results, there are no
long-run figures for false alarms, and nobody should claim any.

## What it takes

- **At least 14 days in a row** on every host, with an unchanged agent
  version and settings. Longer is better.
- **At least five real Linux hosts** that people depend on, of at least three
  kinds: for example a web server that runs an application, a database, a
  build machine, a mail server, one managed by Puppet or Ansible. Test
  machines that sit idle prove nothing.
- In that time, on every host: ordinary logins, a round of system updates, a
  restart, backups, and everything that runs weekly.
- **Not armed.** The agents only alert (the default for a new host). Leave
  `detect.profile` and the severities at their defaults, or note what differs.
- Somebody who gives every incident a verdict within a day or two, while
  people still remember what they did.

## Running it

1. Set the server and the agents up as in
   [GETTING-STARTED.md](GETTING-STARTED.md). Write down the agent version, the
   settings that differ from the defaults, and the start date.
2. Trip one decoy on every host on the first day, and mark it "true
   positive". A silent host that would not have noticed an attack is not a
   quiet host.
3. Give every incident one verdict:
   - **true positive**: a real attack, or a test you did on purpose;
   - **benign**: the rule was right and the activity was allowed;
   - **false positive**: the rule was wrong;
   - **undetermined** only while you are still looking.

   Put the reason in the note, above all for the critical ones.
4. Every stop and every silence of an agent is an incident as well: note what
   it was (the restart, the update).
5. Once a week, and at the end, run the report from any machine that reaches
   the server:

   ```bash
   # once, on the server: a key that can only read
   sudo -u tripvex tripvex-server api-key create --name soak --role viewer --expires-days 60

   scripts/soak-report.sh --url https://tripvex.example.com:8443 \
     --key-file viewer.key --ca-file ca.pem --since 2026-01-05
   ```

   It only reads. It prints, for the period: every host with the days it
   reported and the times it was silent, every rule with its verdicts, every
   incident that would have cut a host off, and which of the criteria below
   are met. The server keeps incidents for `retention_days` (default 90): keep
   the report itself.
6. On each host, at the end: what `sudo tripvex-agent arm` lists before it
   asks (answer no), and, for the agent's own use of memory and its restarts,
   `systemctl show tripvex-agent -p NRestarts -p MemoryCurrent -p CPUUsageNSec`.

If a rule had to be fixed or something had to be allow-listed because of a
critical alert, the 14 days start again on the hosts concerned.

## Passing

All of these, over the same 14 days:

| # | Criterion | From |
|---|---|---|
| 1 | Every host reported for at least 14 days, and the hosts are of the kinds above | report, your notes |
| 2 | Every incident has a verdict other than "undetermined" | report |
| 3 | **Nothing but real attacks and planned tests would have cut a host off**: no critical incident is a false positive or benign | report, `arm` |
| 4 | At most one false positive of any severity per host and week | report |
| 5 | Every silence and stop of an agent is explained, and none was the agent's fault | report, your notes |
| 6 | The agent never restarted by itself and uses less than 200 MB of memory at the end | `systemctl show` |
| 7 | The decoy tripped on the first day was reported on every host | report |

Criterion 3 is strict on purpose. An administrator who adds an administrator
is "benign", and would still have been cut off: such a host needs an
exception, or `tripvex-agent disarm` before that kind of work, and that has to
be found out before it is armed. One failed criterion fails the soak; write it
down all the same.

## What is recorded

For each run: the row below, the final report, `tripvex-server report
false-alarms --days <n>` (the same counts per rule, with confidence
intervals), and an issue for each false positive. Replace host names, user
names and addresses before publishing any of it.

## Results

| Version | Period | Hosts (kinds) | Host-days | Incidents | False positives | Would have cut a host off wrongly | Unexplained silences | Result |
|---|---|---|---|---|---|---|---|---|
| | | | | | | | | **not run yet** |
