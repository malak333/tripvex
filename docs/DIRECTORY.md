# Account lockout everywhere

When an agent contains a host it also locks the account named in the
triggering finding, on that host. That alone does not stop an attacker who
holds the account's password or key from signing in somewhere else. With
`[[directory]]` blocks the server extends the lockout to where the account
lives.

| Type | What happens | Restore |
|---|---|---|
| `okta` | User suspended; all sessions and OAuth tokens revoked | Unsuspended |
| `entra` | Sign-in blocked (`accountEnabled = false`); refresh tokens and sessions revoked | Sign-in re-enabled |
| `active_directory` | Account disabled (`userAccountControl` ACCOUNTDISABLE) over LDAPS | Re-enabled |
| `fleet` | The same **local** account locked on every other host running an agent | Unlocked where it was locked |

## When it fires

Only for an `action` call whose containment really ran: response `isolate` or
`shutdown`, not a dry run, not a test, after the agent's alert-only period,
and at or above the directory's `min_severity` (default `critical`). The
accounts are the ones the agent itself locked (`response.lock_account`),
never root, Administrator or uid 0 accounts.

## Safety rails

An attacker with root on one host can make that host's agent name any
account. The rails limit what that can achieve:

- `protect`: logins never touched (break-glass admins, service accounts).
- `max_per_hour` (default 5): disables beyond it are recorded as **skipped**
  for a person to decide; a flood of incidents cannot lock out the company.
- A lockout that fails for good, succeeds only in part (sessions not ended) or
  is skipped because of `max_per_hour` raises a `directory.lockout_failed`
  alarm: a person has to finish it.
- `dry_run`: record what would happen, call nothing.
- With per-agent keys (the default), a host can only report incidents in its
  own name.
- The AI double-check, when enabled with `gate = "veto"`, can hold the
  containment (and so the lockout) when the activity is confidently benign.
- Every request, result and restore is in the audit log; the incident shows
  each action and its outcome.

Work is queued durably and retried with backoff (permanent errors such as an
unknown user are not retried). `POST /api/v1/incidents/{id}/restore-accounts`
(responder role) undoes everything an incident disabled.

## Mapping host accounts to directory logins

`login_format` turns the local name into the directory login: `"{user}"`
(default, e.g. sAMAccountName on SSSD-joined Linux) or
`"{user}@example.com"` for a UPN. Logins with `@` are looked up by
userPrincipalName in Active Directory, others by sAMAccountName.

## Okta

```toml
[[directory]]
type = "okta"
url = "https://example.okta.com"
api_token = "env:TRIPVEX_OKTA_TOKEN"
login_format = "{user}@example.com"
protect = ["breakglass@example.com"]
```

Create the API token as an admin who can manage users (a custom admin role
with "Edit users' lifecycle states" and "Clear user sessions" is enough).
Okta tokens expire after 30 days unused; Tripvex uses it only when it acts,
so check it with a dry-run directory or keep it in use.

## Microsoft Entra ID

```toml
[[directory]]
type = "entra"
tenant_id = "..."
client_id = "..."
client_secret = "file:/etc/tripvex/entra-secret"
login_format = "{user}@example.com"
```

App registration with **application** permissions
`User.EnableDisableAccount.All` and `User.RevokeSessions.All` (or
`User.ReadWrite.All`), admin consent granted. Graph refuses to disable users
holding privileged admin roles unless the app has a matching role; such
failures are recorded and not retried. Sovereign clouds: set `login_url` and
`graph_url`.

## Active Directory

```toml
[[directory]]
type = "active_directory"
url = "ldaps://dc01.example.com:636"
bind_dn = "CN=svc-tripvex,OU=Service Accounts,DC=example,DC=com"
bind_password = "file:/etc/tripvex/ad-password"
base_dn = "DC=example,DC=com"
ca_file = "/etc/tripvex/tls/ad-ca.pem"
```

LDAPS (or `ldap://` with `starttls = true`) is required. Delegate to the
service account "Read and write userAccountControl" (or the "Disable user
accounts" task) on the OUs holding users; it needs nothing more. Disabling
stops new sign-ins domain-wide. Kerberos tickets already issued stay valid
until they expire (10 hours by default): the agent's host-level lockout and
session kill still matter.

## Local accounts on every host (`fleet`)

```toml
[[directory]]
type = "fleet"
name = "all-hosts"
max_per_hour = 5
protect = ["deploy-ci"]
```

For accounts that exist in no directory (local Linux users, shared admin
accounts, deploy users): when one is cut off on a host, every other host
receives a lock command in its next heartbeat answer and reports back.

- Commands go only to agents that authenticate with their own key, and are
  signed with that key: neither another host nor anyone in the path can make
  an agent lock accounts.
- Each host applies its own rules regardless of what the server asks: never
  root, uid 0 or Administrator, never its `response.never_lock` list, only
  accounts that exist there, and only if `response.fleet_lockout = true`.
- Restoring unlocks only on the hosts that reported the lock, and only
  accounts Tripvex itself locked there. An account that several incidents
  (or the host's own response) want locked is unlocked after the last of them
  is restored.
- Hosts that are offline get the command when they return; commands not
  acknowledged within ten minutes are sent again.
