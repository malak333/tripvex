# Instructions for coding agents

Guidance for AI coding agents (Claude Code, Codex, Copilot and others)
working in this repository. Humans: [CONTRIBUTING.md](CONTRIBUTING.md) has
the same rules with more background.

## The one rule that matters most

**Never run a response action on the machine you're working on.** Tripvex
isolates hosts from the network, powers them off and locks accounts. Running
the agent armed (without `dry_run`), `scripts/e2e.sh` with
`TRIPVEX_E2E_REAL_ISOLATION=1`, `scripts/fleet-e2e.sh` outside Docker, or the
`lab/` scenarios against a real host can cut off the developer's own machine.
`scripts/windows-e2e.ps1` isolates nothing, but clears the Security log of the
Windows it runs on.

- Run the agent with `response.dry_run = true` or `--dry-run`, or
  `response.action = "alert"`.
- Real isolation, shutdown and lockout are tested only in throwaway
  containers or VMs: the CI `e2e` job, `scripts/fleet-e2e.sh` (Docker), and
  the VMs in `lab/`.
- Don't trip the decoys on a host running an armed agent: reading
  `~/.aws/credentials.bak` there is a breach as far as Tripvex knows.

## Layout

| Path | What |
| --- | --- |
| `crates/common` | Wire protocol, request signing, HTTP client shared by both sides |
| `crates/agent` | The agent: `detect/` (one module per rule family), `respond.rs` (isolate, shutdown, lockout, release), `alert.rs` (the three calls and the spool) |
| `crates/server` | The server: `app.rs` (HTTP API), `pipeline.rs` and `worker.rs` (incident flow), `correlate.rs`, `canary.rs`, `directory/`, `notify.rs`, `dashboard.html` |
| `crates/loadgen` | Load generator for the server |
| `docs/` | User documentation; `docs/RULES.md` lists every rule |
| `lab/` | Multi-VM attack lab and its scenarios |
| `scripts/` | End-to-end tests, the release script and the soak report; `scripts/tests/` tests `install.sh` and the release scripts against stand-ins |
| `.github/scripts/` | What the release workflow runs to publish files and image tags; it never replaces a published one |
| `install.sh` | The installer people pipe into `sh` as root: POSIX `sh`, tested by `scripts/tests/install-test.sh` |
| `examples/` | Example configurations |

## Before you finish a change

```bash
cargo fmt --all
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

Also, when relevant:

- New or bumped dependency: `cargo deny check`.
- Edited a workflow: `actionlint` and `.github/scripts/check-pins.sh` (actions
  are pinned to a commit, container images to a digest).
- Edited `install.sh` or a script in `.github/scripts/`: `shellcheck` and
  `scripts/tests/*.sh`.
- Changed the agent or server end to end: `cargo build -p tripvex-server -p tripvex-agent && scripts/e2e.sh target/debug`
  (dry run; safe on a developer machine).
- Server SQL: the tests also run on PostgreSQL with
  `TRIPVEX_TEST_POSTGRES_URL=postgres://...`.

## Conventions

- Detection rules are pure functions over a snapshot (see
  `detect/procs.rs::evaluate`): add a unit test for what fires and for the
  benign look-alike that must not. Add the rule to `docs/RULES.md`.
- Severity decides containment: only `critical` findings contain by
  default. Don't raise a rule to critical unless it is almost never benign.
- Every user-visible change gets a line under `[Unreleased]` in
  `CHANGELOG.md`, and docs change in the same pull request as behaviour.
- Messages and docs are written for an operator under pressure: say what
  happened and what to do next, in plain words.
- Don't commit secrets, tokens, real host names or internal addresses, in
  code, tests, docs or screenshots. Use `example.com` and the documentation
  address ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
- Versions are bumped only by `scripts/release.sh` in a release pull request.
