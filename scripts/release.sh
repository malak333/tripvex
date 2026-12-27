#!/usr/bin/env bash
# Prepare a release: bump the workspace version, turn CHANGELOG.md's
# [Unreleased] section into the new version, and regenerate
# THIRD_PARTY_NOTICES.md.
#
#   scripts/release.sh 0.5.0 [--date YYYY-MM-DD]
#
# It only edits files; it doesn't commit, tag or push. Open a pull request
# with the result (the "Release PR" workflow does all of this for you).
# Once that PR is merged, the "Tag release" workflow tags the merge and
# CI builds and publishes the GitHub release, using this version's
# CHANGELOG section as the release notes.
#
# Needs cargo, python3 and (for the notices) cargo-about.
set -euo pipefail

usage() { echo "usage: scripts/release.sh <version> [--date YYYY-MM-DD]" >&2; exit 2; }

version="${1:-}"
[ -n "$version" ] || usage
shift
date="$(date -u +%Y-%m-%d)"
while [ $# -gt 0 ]; do
  case "$1" in
    --date) date="${2:?--date needs a value}"; shift 2 ;;
    *) usage ;;
  esac
done

cd "$(dirname "$0")/.."

python3 - "$version" "$date" <<'EOF'
import re, sys

version, date = sys.argv[1], sys.argv[2]
semver = r"(\d+)\.(\d+)\.(\d+)"
if not re.fullmatch(semver, version):
    sys.exit(f"release: {version!r} is not a version like 0.5.0")
if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
    sys.exit(f"release: {date!r} is not a date like 2026-12-31")

# Cargo.toml: the version under [workspace.package].
cargo = open("Cargo.toml").read()
m = re.search(r'(\[workspace\.package\][^\[]*?\nversion = ")([^"]+)(")', cargo)
if not m:
    sys.exit("release: no version under [workspace.package] in Cargo.toml")
current = m.group(2)
as_tuple = lambda v: tuple(int(x) for x in re.fullmatch(semver, v).groups())
if as_tuple(version) <= as_tuple(current):
    sys.exit(f"release: {version} is not newer than the current {current}")
cargo = cargo[: m.start(2)] + version + cargo[m.end(2):]

# CHANGELOG.md: [Unreleased] becomes [version] - date, with a fresh, empty
# [Unreleased] above it, and the compare links at the bottom follow.
log = open("CHANGELOG.md").read()
head = "## [Unreleased]\n"
if log.count(head) != 1:
    sys.exit("release: CHANGELOG.md needs exactly one '## [Unreleased]' heading")
start = log.index(head) + len(head)
nxt = log.find("\n## [", start)
body = log[start: nxt if nxt != -1 else len(log)]
if not re.search(r"^- ", body, re.M):
    sys.exit("release: CHANGELOG.md's [Unreleased] section has no entries; "
             "add what changed first")
log = log.replace(head, f"{head}\n## [{version}] - {date}\n", 1)

link = re.search(r"^\[Unreleased\]: (\S+)/compare/v([^.\s]+\.[^.\s]+\.[^.\s]+)\.\.\.HEAD$", log, re.M)
if not link:
    sys.exit("release: no '[Unreleased]: .../compare/vX.Y.Z...HEAD' link in CHANGELOG.md")
repo, previous = link.group(1), link.group(2)
log = log.replace(
    link.group(0),
    f"[Unreleased]: {repo}/compare/v{version}...HEAD\n"
    f"[{version}]: {repo}/compare/v{previous}...v{version}",
    1,
)

open("Cargo.toml", "w").write(cargo)
open("CHANGELOG.md", "w").write(log)
print(f"release: {current} -> {version} ({date})")
EOF

# Cargo.lock: only the workspace's own crates change version.
cargo update --workspace --quiet

if command -v cargo-about >/dev/null 2>&1; then
  cargo about generate --locked -o THIRD_PARTY_NOTICES.md packaging/about/notices.hbs 2>/dev/null
  echo "release: regenerated THIRD_PARTY_NOTICES.md"
else
  echo "release: cargo-about not installed; THIRD_PARTY_NOTICES.md left as is" >&2
fi

case "$version" in
  *.0) echo "release: a new minor version: move PREVIOUS in .github/workflows/ci.yml to the last release before it, so its agents are tested with this server" ;;
esac
echo "release: review with 'git diff', then open a pull request titled 'Release $version'"
