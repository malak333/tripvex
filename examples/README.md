# Example configurations

Ready-to-copy starting points. Every setting not shown keeps its default;
the full, commented references are
[server.example.toml](../crates/server/server.example.toml) and
[agent.example.toml](../crates/agent/agent.example.toml).

| Example | For |
| --- | --- |
| [small-fleet](small-fleet/) | One server on SQLite, up to a few thousand hosts, Slack alerts |
| [postgres-ha](postgres-ha/) | Two or more servers sharing PostgreSQL behind a load balancer |
| [alert-only-rollout](alert-only-rollout/) | Rolling out without cutting anything off until you trust it |
| [puppet](puppet/) | Installing and configuring the agent with Puppet |
| [ansible](ansible/) | Installing and configuring the agent with Ansible |

Replace every `CHANGE-ME`. Secrets can be written inline, as `env:NAME`, or
as `file:/path`. Generate tokens with `tripvex-server gen-token`.

Check a server config with `tripvex-server check-config --config server.toml`.
On a host, `tripvex-agent check --config agent.toml` loads the agent config and
runs one detection pass without sending anything.
