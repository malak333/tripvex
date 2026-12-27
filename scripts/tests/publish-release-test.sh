#!/usr/bin/env bash
# Tests .github/scripts/publish-release.sh against a stand-in for `gh` that
# keeps one release in a folder. Touches no network.
set -euo pipefail
cd "$(dirname "$0")/../.."
script="$PWD/.github/scripts/publish-release.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
fail() { echo "FAIL: $*" >&2; [ ! -f "$work/out" ] || cat "$work/out" >&2; exit 1; }

mkdir "$work/bin"
cat > "$work/bin/gh" <<'EOF'
#!/usr/bin/env bash
# State: $S/draft (true|false; absent = no release), $S/assets/<name>.
set -euo pipefail
echo "gh $*" >> "$S/calls"
sum() { { sha256sum "$1" 2>/dev/null || shasum -a 256 "$1"; } | cut -d' ' -f1; }
put() { # put <clobber> <file>
  [ "$1" = yes ] || [ ! -e "$S/assets/$(basename "$2")" ] || { echo "asset exists: $2" >&2; exit 1; }
  cp "$2" "$S/assets/"
}
case "$1 $2" in
  "api --paginate")
    [ ! -e "$S/down" ] || { echo "HTTP 502" >&2; exit 1; }
    case "$3" in
      */releases)
        printf 'v0.0.1\tfalse\t1\n'
        [ ! -e "$S/draft" ] || printf 'v9.9.9\t%s\t7\n' "$(cat "$S/draft")"
        [ ! -e "$S/newer" ] || printf 'v9.10.0\tfalse\t9\n'
        [ ! -e "$S/twice" ] || printf 'v9.9.9\ttrue\t8\n' ;;
      */releases/7/assets)
        for f in "$S"/assets/*; do [ -e "$f" ] || continue; printf '%s\tsha256:%s\n' "$(basename "$f")" "$(sum "$f")"; done ;;
      *) exit 9 ;;
    esac ;;
  "release create")
    [ ! -e "$S/draft" ] || exit 9
    mkdir -p "$S/assets"; n=0; draft=false
    shift 3
    while [ $# -gt 0 ]; do case "$1" in
      --draft) draft=true ;; --repo | --title | --notes-file) shift ;; --*) ;;
      *) n=$((n + 1)); if [ -e "$S/break-after" ] && [ "$n" -gt "$(cat "$S/break-after")" ]; then echo true > "$S/draft"; exit 1; fi
         put no "$1" ;; esac; shift; done
    echo "$draft" > "$S/draft" ;;
  "release upload")
    shift 3; clobber=no; files=()
    while [ $# -gt 0 ]; do case "$1" in --clobber) clobber=yes ;; --repo) shift ;; *) files+=("$1") ;; esac; shift; done
    [ "$clobber" = no ] || [ "$(cat "$S/draft")" = true ] || { echo "OVERWROTE A PUBLISHED RELEASE" >> "$S/calls"; exit 9; }
    for f in "${files[@]}"; do put "$clobber" "$f"; done ;;
  "release edit") echo false > "$S/draft" ;;
  *) exit 9 ;;
esac
EOF
chmod +x "$work/bin/gh"

fresh() { export S="$work/state-$1"; mkdir -p "$S/assets"; : > "$S/calls"; echo "== $1"; }
build() { # a build's files; $1 = what is in the agent
  rm -rf "$work/dist"; mkdir "$work/dist"
  echo "$1" > "$work/dist/tripvex-agent"; echo server > "$work/dist/tripvex-server"
  (cd "$work/dist" && for f in tripvex-*; do echo "$({ sha256sum "$f" 2>/dev/null || shasum -a 256 "$f"; } | cut -d' ' -f1)  $f"; done > SHA256SUMS)
  echo "signature $RANDOM$RANDOM" > "$work/bundle.json"
  echo "- notes" > "$work/notes.md"
}
publish() { PATH="$work/bin:$PATH" GITHUB_REPOSITORY=o/r bash "$script" v9.9.9 "$work/dist" "$work/bundle.json" "$work/notes.md" > "$work/out" 2>&1; }
published() { [ "$(cat "$S/draft")" = false ] && [ "$(find "$S/assets" -type f | wc -l)" -eq 4 ]; }

fresh first-run; build one
publish || fail "first run"
published || fail "not complete"
grep -q -- '--draft' "$S/calls" || fail "was visible before it was complete"
grep -q -- '--verify-tag' "$S/calls" || fail "tag not verified"
grep -q -- '--draft=false --latest=true' "$S/calls" || fail "install.sh would not find it"

echo "== re-run of the failed jobs: same files, new signature"
cp "$S/assets/bundle.json" "$work/first-bundle"
echo "signature of the re-run" > "$work/bundle.json"
publish || fail "re-run"
cmp -s "$S/assets/bundle.json" "$work/first-bundle" || fail "the published bundle was replaced"
grep -q "nothing to do" "$work/out" || fail "did something"

echo "== a published file is missing"
rm "$S/assets/tripvex-server"
publish || fail "could not complete it"
published || fail "still incomplete"

echo "== another build of the same version is refused, and changes nothing"
rm "$S/assets/tripvex-server"; build two
if publish; then fail "replaced a published file"; fi
grep -q "tripvex-agent" "$work/out" || fail "does not say which file"
[ "$(cat "$S/assets/tripvex-agent")" = one ] || fail "agent replaced"
[ ! -e "$S/assets/tripvex-server" ] || fail "mixed two builds"

fresh stopped-halfway; build one; echo 2 > "$S/break-after"
if publish; then fail "should have failed"; fi
[ "$(cat "$S/draft")" = true ] || fail "half a release was published"
rm "$S/break-after"
publish || fail "could not finish the draft"
published || fail "draft not completed"

fresh page-made-by-hand; build one; echo false > "$S/draft"
publish || fail "could not fill it"
published || fail "not filled"

fresh fix-for-an-older-version; build one; touch "$S/newer"
publish || fail "older version"
published || fail "older version not complete"
grep -q -- '--draft=false --latest=false' "$S/calls" || fail "install.sh would take everybody back to the older version"

fresh github-down; build one; touch "$S/down"
if publish; then fail "went on without knowing what is there"; fi
if grep -q "release create" "$S/calls"; then fail "created a release blindly"; fi

fresh two-drafts; build one; echo true > "$S/draft"; touch "$S/twice"
if publish; then fail "picked one of two"; fi

fresh no-bundle; build one; rm "$work/bundle.json"
if publish; then fail "published unsigned"; fi
[ ! -e "$S/draft" ] || fail "made a release"
if grep -rq OVERWROTE "$work"/state-*/calls; then fail "overwrote"; fi
echo "publish-release: all passed"
