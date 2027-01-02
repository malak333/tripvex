# Contributing to Tripvex

Thanks for helping. Tripvex runs as root on the machines it protects and can
cut them off the network, so changes are held to a high bar: every behavior
has a test, and anything that touches a response action is tested on a real
kernel, not only in unit tests.

- **Found a bug?** [Open an issue](https://github.com/malak333/tripvex/issues/new/choose)
  with the bug report template.
- **Found a vulnerability?** Do not open an issue. Follow
  [SECURITY.md](SECURITY.md).
- **Want a new detection rule?** Use the detection rule template. Say what an
  attacker does, what the agent would see, and what legitimate activity looks
  the same.

## Set up

You need a stable Rust toolchain (`rustup`), plus `curl`, `openssl` and
`python3` for the end-to-end script.

```bash
git clone https://github.com/malak333/tripvex.git
cd tripvex
cargo build --workspace
```

The workspace:

| Crate | What it is |
|---|---|
| `crates/common` | Wire protocol, request signing, minimal HTTP client |
| `crates/agent` | `tripvex-agent`: detection, the three calls, response actions |
| `crates/server` | `tripvex-server`: API, storage, notifiers, dashboard |
| `crates/loadgen` | Load generator for fleet-scale tests (not shipped) |

`packaging/` holds the systemd units and the `.deb` / `.rpm` definitions,
`scripts/` the end-to-end tests, and `lab/` the multi-VM test lab.

## Checks to run before a pull request

CI runs all of these, and a pull request is merged only when they pass:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The server's tests also run on PostgreSQL:

```bash
TRIPVEX_TEST_POSTGRES_URL=postgres://user:pass@127.0.0.1:5432/postgres cargo test -p tripvex-server
```

The end-to-end script starts a real server and agent and checks the whole
path, from a planted decoy being read to the three calls arriving:

```bash
cargo build -p tripvex-server -p tripvex-agent
scripts/e2e.sh target/debug
```

CI also runs real network isolation and release in privileged containers
(iptables and nftables), fleet-wide account lockout across three containers,
and Active Directory lockout against a Samba domain controller. See the `e2e`
job in [.github/workflows/ci.yml](.github/workflows/ci.yml) to run the same
steps locally with Docker.

On Windows, CI runs the agent next to real event logs
(`scripts/windows-e2e.ps1`, dry run). It clears the Security log, so run it
only on a Windows that is thrown away afterwards.

### Dependencies

Adding or bumping a crate? Run [cargo-deny](https://github.com/EmbarkStudios/cargo-deny),
which CI runs too: it fails on known vulnerabilities (RustSec), licenses
outside the list in [deny.toml](deny.toml), OpenSSL, and crates from outside
crates.io.

```bash
cargo deny check
```

### Other workflows

- **CodeQL** ([codeql.yml](.github/workflows/codeql.yml)) scans the Rust
  code and the workflows. It is skipped while the repository is private.
- **Mutation testing** ([mutants.yml](.github/workflows/mutants.yml)) runs
  weekly with [cargo-mutants](https://mutants.rs) and lists the code
  changes no test notices. To try one file locally:
  `cargo mutants -p tripvex-agent --file crates/agent/src/detect/playbook.rs`.
- **actionlint**: run `actionlint` after editing a workflow; CI checks them
  too. Actions are pinned to a commit and images to a digest, and
  `.github/scripts/check-pins.sh` fails on one that isn't.
- **Scripts**: `scripts/tests/*.sh` test `install.sh`, the release scripts and
  the soak report against stand-ins; they install and publish nothing.

## Testing response actions

Never run isolation or shutdown on your own machine. Use a container, a VM or
the lab:

- `--dry-run` (or `response.dry_run = true`) logs the decision and does
  nothing.
- The [test lab](lab/README.md) runs attacker and target VMs on a host-only
  network and checks that the right rule fired and the right response ran.

## Writing a detection rule

The default profile is **high certainty**: a rule belongs there only if a
legitimate system almost never does it. Anything noisier goes in the
`extended` profile. For each rule:

1. Add it to [docs/RULES.md](docs/RULES.md) with its severity and profile.
2. Write the alert for someone who is not a security specialist: what
   happened (with the evidence), what was blocked, and what to check, as
   numbered steps.
3. Test both sides: it fires on the attack, and it stays quiet on the
   legitimate activity that looks closest to it.
4. Make sure a finding that survives a reboot cannot boot-loop a machine.

## Pull requests

- Keep one change per pull request, and say in the description what changed
  and how you tested it.
- Add a line under `[Unreleased]` in [CHANGELOG.md](CHANGELOG.md) for
  anything a user would notice.
- Update the docs in the same pull request when behavior or configuration
  changes.

## Releasing

Maintainers release from the Actions tab:

1. Make sure `[Unreleased]` in CHANGELOG.md says what changed.
2. Run the **Release PR** workflow with the new version, for example
   `0.5.0`. It runs [scripts/release.sh](scripts/release.sh), which bumps
   the version in `Cargo.toml` and `Cargo.lock`, turns `[Unreleased]` into
   `[0.5.0] - <date>` and regenerates
   [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), then opens a pull
   request.
3. Merge it. **Tag release** tags the merge `v0.5.0`, and CI builds every
   binary and package, signs them (build provenance), publishes the server
   image and then the GitHub release with `SHA256SUMS`, using the CHANGELOG
   section as its notes. With a new minor version, also move `PREVIOUS` in
   [ci.yml](.github/workflows/ci.yml) to the release before it.

If a job of a release run fails, use **Re-run failed jobs**: it goes on with
the files that are built already. **Re-run all jobs** builds them anew and
stops if a file that is already published would change. Published files and
image tags are never replaced; if one is wrong, release a new version.

You can also run `scripts/release.sh 0.5.0` locally and open the pull
request yourself; merging it tags the release the same way.

## License

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in Tripvex by you, as defined in the Apache-2.0
license, is dual licensed under MIT OR Apache-2.0, without any additional
terms or conditions.
