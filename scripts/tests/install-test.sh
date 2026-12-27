#!/usr/bin/env bash
# Tests install.sh against a made-up release in a folder: curl, gh, uname, id
# and chown are stand-ins, and every system path is moved into that folder, so
# nothing on this machine is installed or changed.
#   scripts/tests/install-test.sh [shell to run it with, for example: dash]
set -euo pipefail
cd "$(dirname "$0")/../.."
[ $# -gt 0 ] || set -- sh
SHELL_CMD=("$@")
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export W="$work"
fail() { echo "FAIL: $*" >&2; sed 's/^/  | /' "$work/out" >&2; exit 1; }
mkdir -p "$work/bin" "$work/etc" "$work/usr/sbin" "$work/cwd"

# Only these programs exist for the script; no real gh or curl.
for t in awk sed tr grep cut head cat cp ln mv rm mkdir mktemp chmod dirname date \
         sha256sum shasum openssl "${SHELL_CMD[0]}"; do
  p="$(command -v "$t" || true)"
  [ -z "$p" ] || ln -s "$p" "$work/bin/$(basename "$t")"
done
stub() { cat > "$work/bin/$1"; chmod +x "$work/bin/$1"; }
stub uname <<'EOF'
#!/bin/sh
case "$1" in -s) echo "${FAKE_OS:-Linux}" ;; -m) echo "${FAKE_ARCH:-x86_64}" ;; esac
EOF
stub id <<'EOF'
#!/bin/sh
echo 0
EOF
stub chown <<'EOF'
#!/bin/sh
exit 0
EOF
stub curl <<'EOF'
#!/bin/bash
out=""; url=""
while [ $# -gt 0 ]; do case "$1" in
  -o) out="$2"; shift ;; -H) shift ;; -K) cat > /dev/null; shift ;; https://*) url="$1" ;; esac; shift; done
echo "$url" >> "$W/urls"
case "$url" in
  */releases/latest) f="$W/release/json" ;;
  */releases/tags/*) f="$W/release/json" ;;
  */releases/assets/*) f="$W/release/${url##*/}" ;;
esac
[ -e "$f" ] || exit 22
if [ -n "$out" ]; then cat "$f" > "$out"; else cat "$f"; fi
EOF
# FAKE_GH: ok | bad | old | out (not signed in)
gh_on() { stub gh <<'EOF'
#!/bin/bash
echo "$*" >> "$W/gh-calls"
case "$*" in
  "attestation verify --help") [ "$FAKE_GH" = old ] || echo "      --source-ref string"; exit 0 ;;
  "auth status") [ "$FAKE_GH" != out ] ;;
  "attestation verify"*) [ "$FAKE_GH" != bad ] || { echo "Error: verifying with issuer sigstore.dev"; exit 1; } ;;
esac
EOF
}
gh_off() { rm -f "$work/bin/gh"; }

release() { # release <tag> [bundle]
  rm -rf "$work/release"; mkdir "$work/release"
  local n=1 f assets=""
  # The "agent": says what it was called with, and swallows its input as a
  # real program might.
  cat > "$work/release/agent" <<'EOF'
#!/bin/sh
{ for a in "$@"; do printf '[%s]' "$a"; done; echo " token=${TRIPVEX_TOKEN-unset}"; } >> "$W/agent-calls"
echo "$0" > "$W/agent-path"
cat > /dev/null
EOF
  local names=(tripvex-agent-x86_64-unknown-linux-musl tripvex-agent-aarch64-apple-darwin tripvex-server-x86_64-unknown-linux-musl)
  for f in "${names[@]}"; do
    cp "$work/release/agent" "$work/release/$n"
    echo "$({ sha256sum "$work/release/$n" 2>/dev/null || shasum -a 256 "$work/release/$n"; } | cut -d' ' -f1)  $f" >> "$work/release/sums"
    assets="$assets{\"url\":\"https://api.github.com/repos/malak333/tripvex/releases/assets/$n\",\"name\":\"$f\"},"
    n=$((n + 1))
  done
  cp "$work/release/sums" "$work/release/90"
  assets="$assets{\"url\":\"https://api.github.com/repos/malak333/tripvex/releases/assets/90\",\"name\":\"SHA256SUMS\"}"
  if [ "${2:-}" = bundle ]; then
    echo '{}' > "$work/release/91"
    assets="$assets,{\"url\":\"https://api.github.com/repos/malak333/tripvex/releases/assets/91\",\"name\":\"tripvex-provenance.sigstore.json\"}"
  fi
  echo "{\"tag_name\": \"$1\",\"assets\":[$assets]}" > "$work/release/json"
}

sed -e "s#/etc/tripvex/agent.toml#$work/etc/agent.toml#g" -e "s#/usr/sbin#$work/usr/sbin#g" \
    -e "s#/usr/local/bin#$work/usr/local/bin#g" -e "s#/usr/local/sbin#$work/usr/local/sbin#g" install.sh > "$work/install.sh"
if grep -nE '(>|cp|mv|place).* /(etc|usr)/' "$work/install.sh"; then echo "FAIL: a system path is left" >&2; exit 1; fi

# As people run it: the script on standard input.
run() {
  : > "$work/agent-calls"; : > "$work/gh-calls"; : > "$work/urls"
  (cd "$work/cwd" && env PATH="$work/bin" TMPDIR="$work" "${SHELL_CMD[@]}" -s -- "$@" < "$work/install.sh") > "$work/out" 2>&1
}
says() { grep -qF -- "$1" "$work/out" || fail "does not say: $1"; }
called() { [ "$(cat "$work/agent-calls")" = "$1" ] || fail "agent called with: $(cat "$work/agent-calls")"; }
not_run() { [ ! -s "$work/agent-calls" ] || fail "the agent ran"; }
refused() { if run "$@"; then fail "went on: $*"; fi; not_run; }
URL=https://tripvex.example.com:8443
export TRIPVEX_TOKEN=not-a-real-token-000000000000
export FAKE_GH=ok

echo "== first install, no gh"
release v0.5.0 bundle; gh_off
run agent --server "$URL" || fail "install"
called "[install][--server][$URL] token=$TRIPVEX_TOKEN"
says "checksum ok"; says "only the checksum was checked"; says "(gh) is not installed"
says "gh attestation verify <file> --repo malak333/tripvex --source-ref refs/tags/v0.5.0"
says "tripvex-server agent approve"
if grep -q "$TRIPVEX_TOKEN" "$work/out"; then fail "printed the token"; fi
# Many hardened hosts mount /tmp noexec.
case "$(cat "$work/agent-path")" in "$work/usr/local/sbin/"*) ;; *) fail "ran the agent from $(cat "$work/agent-path")" ;; esac
[ -z "$(ls "$work/usr/local/sbin")" ] || fail "left files in sbin"
# RHEL's sudo looks in /usr/sbin, not in /usr/local/sbin.
[ "$(readlink "$work/usr/sbin/tripvex-agent")" = "$work/usr/local/sbin/tripvex-agent" ] || fail "sudo will not find the agent"
rm "$work/usr/sbin/tripvex-agent"; echo packaged > "$work/usr/sbin/tripvex-agent"
run agent --server "$URL" || fail "beside a package"
[ "$(cat "$work/usr/sbin/tripvex-agent")" = packaged ] || fail "touched the package's file"
rm "$work/usr/sbin/tripvex-agent"

if grep -q "arms by itself" "$work/out"; then fail "v0.5.0 does not"; fi

echo "== options are passed on"
printf -- '-----BEGIN CERTIFICATE-----\n' > "$work/my ca.pem"
run agent --server http://192.0.2.10:8443 --ca-file "$work/my ca.pem" --allow-http --replace-config || fail "options"
called "[install][--server][http://192.0.2.10:8443][--ca-file][$work/my ca.pem][--allow-http][--replace-config] token=$TRIPVEX_TOKEN"

echo "== refused before anything is downloaded"
refused agent --server http://192.0.2.10:8443; says "not encrypted"
[ ! -s "$work/urls" ] || fail "downloaded first"
refused agent --server HTTP://tripvex.example.com; says "not encrypted"
refused agent --server "$URL" --ca-file "$work/none.pem"; says "cannot read the CA file"
printf -- '-----BEGIN CERTIFICATE-----\n-----BEGIN EC PRIVATE KEY-----\n' > "$work/both.pem"
refused agent --server "$URL" --ca-file "$work/both.pem"; says "holds a private key"
refused agent --ca-file "$work/my ca.pem"
refused server --server "$URL"
run agent --server http://127.0.0.1:8443 || fail "loopback over http is fine"

echo "== running it again is the upgrade"
echo "# mine" > "$work/etc/agent.toml"
run agent --server "$URL" || fail "upgrade"
says "was kept"; [ "$(cat "$work/etc/agent.toml")" = "# mine" ] || fail "config touched"
run agent || fail "upgrade without --server"
called "[install] token=unset"
rm "$work/etc/agent.toml"

echo "== with gh: the provenance is checked"
gh_on
run agent --server "$URL" || fail "gh ok"
says "provenance ok"
grep -q -- "--source-ref refs/tags/v0.5.0 --deny-self-hosted-runners --bundle" "$work/gh-calls" || fail "gh asked: $(cat "$work/gh-calls")"
grep -q -- "--signer-workflow malak333/tripvex/.github/workflows/ci.yml" "$work/gh-calls" || fail "workflow not pinned"
FAKE_GH=out run agent --server "$URL" || fail "with the bundle no sign-in is needed"
says "provenance ok"
FAKE_GH=bad refused agent --server "$URL"; says "no valid provenance"; says "nothing was installed"
FAKE_GH=bad refused agent --server "$URL" --download-only
[ -z "$(ls "$work/cwd")" ] || fail "left the bad file behind"
release v0.5.0
run agent --server "$URL" || fail "signed in, no bundle"
says "provenance ok"
FAKE_GH=out run agent --server "$URL" || fail "not signed in, no bundle"
says "only the checksum"; says "not signed in"
FAKE_GH=old run agent --server "$URL" || fail "old gh"
says "too old"

echo "== TRIPVEX_REQUIRE_ATTESTATION"
export TRIPVEX_REQUIRE_ATTESTATION=1
run agent --server "$URL" || fail "required and there"
FAKE_GH=out refused agent --server "$URL"
FAKE_GH=old refused agent --server "$URL"
gh_off; refused agent --server "$URL"; says "TRIPVEX_REQUIRE_ATTESTATION is set"
gh_on; release v0.4.4; refused agent --server "$URL"; says "before v0.5.0"
unset TRIPVEX_REQUIRE_ATTESTATION

echo "== releases from before signing still install"
run agent --server "$URL" --version v0.4.4 || fail "0.4.4"
called "[install][--server][$URL] token=$TRIPVEX_TOKEN"
says "no signed provenance"; says "arms by itself"
if grep -q "attestation verify --repo" "$work/gh-calls"; then fail "asked gh for nothing"; fi
run agent --server http://192.0.2.10:8443 --allow-http --version v0.4.4 || fail "0.4.4 over http"
called "[install][--server][http://192.0.2.10:8443] token=$TRIPVEX_TOKEN"
refused agent --server "$URL" --ca-file "$work/my ca.pem" --version v0.4.4
echo "# mine" > "$work/etc/agent.toml"
refused agent --server "$URL" --version v0.4.4; says "would replace"
run agent --version v0.4.4 || fail "going back keeps the config"
called "[install] token=unset"
run agent --server "$URL" --version v0.4.4 --replace-config || fail "asked for"
[ "$(cat "$work"/etc/agent.toml.bak-*)" = "# mine" ] || fail "old config lost"
rm -f "$work"/etc/agent.toml*

echo "== damaged or wrong downloads"
release v0.5.0 bundle; echo "# tampered" >> "$work/release/1"
refused agent --server "$URL"; says "checksum mismatch"
release v0.5.0 bundle; refused agent --server "$URL" --version v0.6.0; says "asked for v0.6.0"
release 'v0.5.0;x' bundle; refused agent --server "$URL"; says "unexpected release tag"
release v0.5.0 bundle
head -n 200 "$work/install.sh" > "$work/half"
(cd "$work/cwd" && env PATH="$work/bin" "${SHELL_CMD[@]}" -s -- agent --server "$URL" < "$work/half") > "$work/out" 2>&1 || true
not_run

echo "== other ways in"
run agent || fail "binary only"
[ -x "$work/usr/sbin/tripvex-agent" ] || fail "binary not placed"
run agent --download-only || fail "download only"
[ -x "$work/cwd/tripvex-agent-x86_64-unknown-linux-musl" ] || fail "nothing downloaded"
not_run
run server || fail "server without a package manager"
[ -x "$work/usr/local/bin/tripvex-server" ] || fail "server not placed"
says "GETTING-STARTED.md"
FAKE_OS=Darwin FAKE_ARCH=arm64 run agent --server "$URL" || fail "macOS"
says "alpha and only alert by default"
FAKE_OS=MINGW64_NT-10.0 refused agent --server "$URL"; says "Windows"
echo "install.sh (${SHELL_CMD[*]}): all passed"
