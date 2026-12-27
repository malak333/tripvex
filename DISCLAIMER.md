# Disclaimer

## Use it on machines you're responsible for

Tripvex changes the machines it runs on: it can cut a host off the network,
power it off and lock user accounts, locally and through Okta, Entra ID or
Active Directory. Install it only on systems you own or administer, with
the agreement of whoever depends on them. Rehearse first: agents only alert
until someone runs `tripvex-agent arm` on the host, and `response.dry_run = true` shows what would have
happened without doing it.

The lab and test scripts in this repository (`lab/`, `scripts/*e2e.sh`)
simulate attacks, such as reverse shells, backdoor accounts and decoy reads,
to check that detection works. Run them only against machines you set up for
that purpose.

## What Tripvex can't do

Tripvex is a tripwire, not a guarantee. Plan around these limits:

- **It detects a breach that has already happened.** It doesn't stop the
  exploit that got the attacker in; containment limits what happens next.
- **An attacker with root can stop it.** Stopping the agent sends an alert,
  and the server raises one when a host goes quiet, but a host agent can't
  defend itself against the machine's own administrator. Watch for those
  alerts.
- **It sees what its rules look for.** An attacker who never touches a decoy,
  never adds an administrator, never starts a shell from a service and stays
  within the other rules won't be detected. [RULES.md](docs/RULES.md#how-detection-works-and-its-limits)
  describes how each signal is gathered and where it can be missed.
- **Containment has side effects.** An isolated host stops serving traffic;
  a shutdown loses unsaved work; a locked account locks out its owner. The
  defaults (critical findings only, start-up findings never acted on, a
  cooldown after each response) reduce the risk of acting on a false alarm;
  they don't remove it.
- **AI review is advisory.** Claude or ChatGPT can be wrong, and in `veto`
  mode can hold containment that should have happened. Decoy rules are never
  vetoed.

## No warranty

Tripvex is provided "as is", without warranty of any kind, under the terms of
the [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE) license. You're
responsible for how it's configured and for what it does on your systems.

To report a security problem in Tripvex itself, see [SECURITY.md](SECURITY.md).
