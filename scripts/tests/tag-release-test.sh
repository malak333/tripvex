#!/usr/bin/env bash
# Tests the script inside .github/workflows/tag-release.yml in a throwaway
# repository, against stand-ins for `gh` and `cargo`. Pushes nowhere.
set -euo pipefail
cd "$(dirname "$0")/../.."
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
fail() { echo "FAIL: $*" >&2; cat "$work/out" >&2; exit 1; }
awk '/^        run: \|/ { on = 1; next } on { sub(/^          /, ""); print }' .github/workflows/tag-release.yml > "$work/step.sh"
grep -q "gh workflow run" "$work/step.sh" || { echo "FAIL: no script found in the workflow" >&2; exit 1; }

export S="$work"
mkdir "$work/bin"
printf '#!/bin/sh\necho "{\\"packages\\":[{\\"name\\":\\"tripvex-agent\\",\\"version\\":\\"$(cat "$S/version")\\"}]}"\n' > "$work/bin/cargo"
cat > "$work/bin/gh" <<'STUB'
#!/bin/sh
case "$1 $2" in
  "workflow run") [ ! -e "$S/down" ] || { echo "HTTP 502" >&2; exit 1; }; echo "$5" >> "$S/started" ;;
  "run list") grep -x "$6" "$S/started" || true ;;
  *) exit 9 ;;
esac
STUB
chmod +x "$work/bin/"*
git init -q --bare "$work/origin"
git init -q "$work/repo"
cd "$work/repo"
git config user.name t; git config user.email t@example.com
git remote add origin "$work/origin"
commit() { echo "$1" > "$S/version"; printf '## [%s]\n' "$1" > CHANGELOG.md; echo "$RANDOM" > x; git add .; git commit -qm "$1"; }
step() { PATH="$work/bin:$PATH" bash -e "$work/step.sh" > "$work/out" 2>&1; }
started() { [ "$(tr '\n' ' ' < "$S/started")" = "$1" ] || fail "CI started for: $(cat "$S/started")"; }
: > "$S/started"

commit 1.0.0; step || fail "first release"
started "v1.0.0 "
git -C "$work/origin" rev-parse -q --verify v1.0.0 >/dev/null || fail "tag not pushed"
step || fail "again"; started "v1.0.0 "
commit 1.0.0; step || fail "same version, later commit"; started "v1.0.0 "

# The tag is there but CI was never started: a re-run has to do that.
commit 1.1.0; touch "$S/down"
if step; then fail "did not notice"; fi
rm "$S/down"; step || fail "re-run"
started "v1.0.0 v1.1.0 "

commit 1.2.0; echo > CHANGELOG.md
if step; then fail "released without a changelog"; fi
started "v1.0.0 v1.1.0 "
echo "tag-release: all passed"
