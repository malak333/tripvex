## What changed

<!-- What this pull request does, and why. -->

## How it was tested

<!-- Unit tests, scripts/e2e.sh, the lab, a real host. Response actions (isolate, shutdown, account lockout) need a test on a real kernel or container, not only unit tests. -->

## Checklist

- [ ] `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace` pass
- [ ] Docs updated for any change in behavior or configuration
- [ ] A line under `[Unreleased]` in `CHANGELOG.md` for anything a user would notice
- [ ] No secrets, tokens or real hostnames in code, tests or logs
