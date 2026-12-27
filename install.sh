#!/bin/sh
# Tripvex installer: downloads a release from GitHub, checks it, and installs
# or upgrades it.
#
#   Agent (run as root):
#     curl -fsSL https://raw.githubusercontent.com/malak333/tripvex/main/install.sh \
#       | TRIPVEX_TOKEN=<agent token> sh -s -- agent --server https://tripvex.example.com:8443
#
#   Server (run as root):
#     curl -fsSL https://raw.githubusercontent.com/malak333/tripvex/main/install.sh | sh -s -- server
#
# Running the same command again is the upgrade: it installs the latest
# release and keeps the configuration that is there.
#
# Options:
#   --server <url>     Agent: the Tripvex server to report to
#   --token <token>    Agent: the agent token (prefer the TRIPVEX_TOKEN
#                      environment variable, which stays out of `ps`)
#   --ca-file <pem>    Agent: trust this CA for the server's certificate (a
#                      private CA); it is copied next to the agent's config
#   --allow-http       Agent: accept an http:// server that is not this host.
#                      The token and the alerts then cross the network
#                      readable by anyone on the way. For test networks only
#   --replace-config   Agent: write a new config over the one that is there
#                      (the old one is kept as agent.toml.bak-<time>)
#   --version <vX.Y.Z> Install this release instead of the latest
#   --download-only    Download and check into the current folder; install nothing
#
# What is checked: every file against the release's SHA256SUMS, and, where the
# GitHub CLI (`gh`) is installed, its signed build provenance: that this
# repository's release workflow built it from this version's tag. Without `gh`
# the script says that only the checksum was checked. Set
# TRIPVEX_REQUIRE_ATTESTATION=1 to install nothing that is not proven.
# Releases before v0.5.0 have no provenance.
#
# GITHUB_TOKEN is optional: set it when GitHub refuses because too many
# requests came from your address. Without --server, an agent that is already set up is upgraded; on a new
# host the binary is installed but not registered as a service: run
# `tripvex-agent install --server <url>` afterwards.
set -eu

REPO="malak333/tripvex"
API="https://api.github.com/repos/$REPO"
# The signed provenance of a release's files, attached to the release.
BUNDLE="tripvex-provenance.sigstore.json"
AGENT_CONFIG="/etc/tripvex/agent.toml"

say() { printf 'tripvex-install: %s\n' "$*" >&2; }
die() { say "error: $*"; exit 1; }

usage() {
    cat >&2 <<'EOF_USAGE'
usage: install.sh agent  --server <url> [--token <token>] [--ca-file <pem>] [--allow-http]
                         [--replace-config] [--version <vX.Y.Z>] [--download-only]
       install.sh server [--version <vX.Y.Z>] [--download-only]

The agent token can also come from TRIPVEX_TOKEN (preferred: it stays out of
`ps`). Running it again upgrades and keeps the configuration.
TRIPVEX_REQUIRE_ATTESTATION=1 refuses anything whose signed build provenance
could not be checked (needs the GitHub CLI, gh). GITHUB_TOKEN is optional, for
when GitHub refuses because of too many requests from your address.
EOF_USAGE
    exit 2
}

# --- download helpers -------------------------------------------------------

# The token goes to curl on stdin (-K -), never on its command line.
curl_auth() {
    if [ -n "${GITHUB_TOKEN:-}" ]; then
        printf 'header = "Authorization: Bearer %s"\n' "$GITHUB_TOKEN" | curl -K - "$@"
    else
        curl "$@"
    fi
}

release_json() {
    if [ -n "$version" ]; then
        curl_auth -fsSL -H "Accept: application/vnd.github+json" "$API/releases/tags/$version"
    else
        curl_auth -fsSL -H "Accept: application/vnd.github+json" "$API/releases/latest"
    fi
}

# Prints the API URL of the release asset named $1, from the JSON in $json.
asset_url() {
    printf '%s' "$json" | tr ',{}' '\n\n\n' | awk -v want="$1" '
        /"url": *"https:\/\/api\.github\.com\/repos\/.*\/releases\/assets\/[0-9]+"/ {
            u = $0; sub(/.*"url": *"/, "", u); sub(/".*/, "", u)
        }
        /"name": *"/ {
            n = $0; sub(/.*"name": *"/, "", n); sub(/".*/, "", n)
            if (n == want && u != "") { print u; exit }
        }'
}

fetch() { # fetch <asset name> <destination>
    url=$(asset_url "$1")
    [ -n "$url" ] || die "release $tag has no file named $1"
    curl_auth -fsSL -H "Accept: application/octet-stream" -o "$2" "$url" ||
        die "could not download $1"
}

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$1" | awk '{print $NF}'
    else
        die "need sha256sum, shasum or openssl to check the download"
    fi
}

check_sum() { # check_sum <file> <asset name>
    want=$(awk -v n="$2" '$2 == n || $2 == "*" n { print $1; exit }' "$tmp/SHA256SUMS")
    [ -n "$want" ] || die "$2 is not listed in SHA256SUMS"
    got=$(sha256 "$1")
    [ "$got" = "$want" ] || die "checksum mismatch for $2 (expected $want, got $got)"
    say "checksum ok: $2"
}

# Releases from before signing (and before `install` kept an existing config).
before_0_5() {
    case "$1" in
        v0.[0-3].* | v0.4.[0-4]) return 0 ;;
        *) return 1 ;;
    esac
}

# Who built the file, not only whether it arrived whole: SHA256SUMS comes from
# the same place as the file, so whoever can replace one can replace both.
check_provenance() { # check_provenance <file> <asset name>
    why=""
    if before_0_5 "$tag"; then
        why="releases before v0.5.0 have no signed provenance"
    elif ! command -v gh >/dev/null 2>&1; then
        why="the GitHub CLI (gh) is not installed"
    elif ! gh attestation verify --help 2>/dev/null | grep -q -e '--source-ref'; then
        why="the GitHub CLI (gh) here is too old for it"
    else
        file="$1"
        # Built by this repository's release workflow, from this very tag: a
        # genuine file of another version does not pass for this one.
        set -- --repo "$REPO" --signer-workflow "$REPO/.github/workflows/ci.yml" \
            --source-ref "refs/tags/$tag" --deny-self-hosted-runners
        if [ -n "$(asset_url "$BUNDLE")" ]; then
            # With the bundle at hand gh needs no sign-in.
            [ -f "$tmp/$BUNDLE" ] || fetch "$BUNDLE" "$tmp/$BUNDLE"
            set -- "$@" --bundle "$tmp/$BUNDLE"
        elif ! GH_HOST=github.com gh auth status >/dev/null 2>&1; then
            why="release $tag has no $BUNDLE, and gh is not signed in to ask GitHub for it"
        fi
        if [ -z "$why" ]; then
            if GH_HOST=github.com gh attestation verify "$file" "$@" >"$tmp/gh.log" 2>&1; then
                say "provenance ok: $asset was built by $REPO's release workflow from $tag"
                return 0
            fi
            sed 's/^/  gh: /' "$tmp/gh.log" >&2
            die "$asset has no valid provenance for $tag: nothing was installed. If gh could not reach the network, try again; otherwise do not use this file, and report it (https://github.com/$REPO/security)"
        fi
    fi
    if [ "$require_attestation" -eq 1 ]; then
        die "the provenance of $asset could not be checked: $why. Nothing was installed (TRIPVEX_REQUIRE_ATTESTATION is set)"
    fi
    say "NOTE: only the checksum was checked, not who built the file: $why."
    if ! before_0_5 "$tag"; then
        say "  To check it, on any machine with gh:"
        say "  gh attestation verify <file> --repo $REPO --source-ref refs/tags/$tag"
    fi
}

# Put a program in place under a temporary name first: a running one cannot be
# overwritten, but it can be replaced.
place() { # place <file> <destination>
    mkdir -p "$(dirname "$2")"
    cp "$1" "$2.new"
    chown 0:0 "$2.new"
    chmod 755 "$2.new"
    mv -f "$2.new" "$2"
}

# RHEL's sudo does not look in /usr/local/sbin, and `sudo tripvex-agent
# release` has to work there too.
link_agent() {
    [ "$os" = Linux ] || return 0
    [ -e /usr/sbin/tripvex-agent ] || [ -L /usr/sbin/tripvex-agent ] ||
        ln -s /usr/local/sbin/tripvex-agent /usr/sbin/tripvex-agent ||
        say "note: with sudo, use the full path: /usr/local/sbin/tripvex-agent"
}

# Everything below runs only once the whole script has arrived.
main() {

component=""
server_url=""
token="${TRIPVEX_TOKEN:-}"
ca_file=""
allow_http=0
replace_config=0
version=""
download_only=0
case "${TRIPVEX_REQUIRE_ATTESTATION:-0}" in
    0 | no | false) require_attestation=0 ;;
    *) require_attestation=1 ;;
esac

while [ $# -gt 0 ]; do
    case "$1" in
        agent | server) component="$1" ;;
        --server) [ $# -ge 2 ] || die "--server needs a URL"; server_url="$2"; shift ;;
        --token) [ $# -ge 2 ] || die "--token needs a value"; token="$2"; shift ;;
        --ca-file) [ $# -ge 2 ] || die "--ca-file needs a PEM file"; ca_file="$2"; shift ;;
        --allow-http) allow_http=1 ;;
        --replace-config) replace_config=1 ;;
        --version) [ $# -ge 2 ] || die "--version needs a tag"; version="$2"; shift ;;
        --download-only) download_only=1 ;;
        -h | --help) usage ;;
        *) die "unknown argument '$1' (try --help)" ;;
    esac
    shift
done
[ -n "$component" ] || die "say what to install: 'agent' or 'server' (try --help)"
if [ "$component" = server ] && [ -n "$server_url$ca_file" ]; then
    die "--server and --ca-file are for the agent; the server is set up in /etc/tripvex/server.toml"
fi
if [ -z "$server_url" ] && [ -n "$ca_file" ]; then
    die "--ca-file goes with --server <url>"
fi
if [ -n "$ca_file" ]; then
    [ -r "$ca_file" ] || die "cannot read the CA file $ca_file"
    grep -q -e '-----BEGIN CERTIFICATE-----' "$ca_file" || die "$ca_file is not a PEM certificate"
    if grep -q -e 'PRIVATE KEY-----' "$ca_file"; then
        die "$ca_file holds a private key. Agents need the CA's certificate only; keep the key off this host"
    fi
fi
case "$server_url" in
    http://127.* | http://localhost | http://localhost[:/]* | "http://[::1]"*) ;;
    [hH][tT][tT][pP]://*)
        [ "$allow_http" -eq 1 ] || die "$server_url is not encrypted: anyone on the way can read the agent token and the alerts. Use https:// (docs/GETTING-STARTED.md sets it up), or pass --allow-http on a test network" ;;
esac

command -v curl >/dev/null 2>&1 || die "curl is required"

# --- what to download ---------------------------------------------------------

os=$(uname -s)
arch=$(uname -m)
case "$os/$arch" in
    Linux/x86_64 | Linux/amd64) target="x86_64-unknown-linux-musl"; deb_arch="amd64"; rpm_arch="x86_64" ;;
    Linux/aarch64 | Linux/arm64) target="aarch64-unknown-linux-musl"; deb_arch="arm64"; rpm_arch="aarch64" ;;
    Linux/i?86) target="i686-unknown-linux-musl"; deb_arch=""; rpm_arch="" ;;
    Darwin/arm64) target="aarch64-apple-darwin"; deb_arch=""; rpm_arch="" ;;
    MINGW*/* | MSYS*/* | CYGWIN*/*)
        die "this script does not install on Windows: download tripvex-agent-x86_64-pc-windows-msvc.exe from https://github.com/$REPO/releases and run '.\\tripvex-agent... install --server <url>' as Administrator (alpha, alerts only by default)" ;;
    *) die "no prebuilt $component for $os $arch; see https://github.com/$REPO#supported-platforms" ;;
esac
if [ "$component" = server ] && [ "$target" = "i686-unknown-linux-musl" ]; then
    die "the server is not built for 32-bit Linux"
fi

if [ "$download_only" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
    die "run as root (or use --download-only)"
fi

json=$(release_json) || {
    if [ -z "${GITHUB_TOKEN:-}" ]; then
        die "could not read the release ${version:-latest} from GitHub. Check the version and that this machine reaches api.github.com; after too many requests from your address, wait an hour or set GITHUB_TOKEN"
    fi
    die "could not read the release ${version:-latest}"
}
tag=$(printf '%s' "$json" | tr ',' '\n' | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1)
case "$tag" in
    "") die "could not find the release tag" ;;
    v[0-9]*) ;;
    *) die "unexpected release tag '$tag'" ;;
esac
case "$tag" in *[!0-9A-Za-z.+-]*) die "unexpected release tag '$tag'" ;; esac
[ -z "$version" ] || [ "$tag" = "$version" ] || die "asked for $version but GitHub answered $tag"
ver=${tag#v}
say "installing tripvex-$component $tag for $target"
if [ "$component" = agent ]; then
    if before_0_5 "$tag"; then
        say "NOTE: $tag arms by itself: a host that has had it, or a later version, for 14 days is cut off at the next critical finding. To only get alerts, set action = \"alert\" under [response] in $AGENT_CONFIG."
    elif [ "$os" = Darwin ]; then
        say "NOTE: the macOS and Windows agents are alpha and only alert by default. Try them on test machines first."
    fi
fi

# An agent from before v0.5.0 does not know the newer options, and writes its
# config over the one that is there.
if [ "$component" = agent ] && [ "$download_only" -eq 0 ] && before_0_5 "$tag"; then
    [ -z "$ca_file" ] || die "--ca-file needs v0.5.0 or later: with $tag, install without --server and set server.ca_file in $AGENT_CONFIG"
    if [ -n "$server_url" ] && [ -e "$AGENT_CONFIG" ]; then
        [ "$replace_config" -eq 1 ] || die "$tag would replace $AGENT_CONFIG with its defaults, and may start isolating this host. Leave --server out to keep the config, or pass --replace-config"
        old_config="$AGENT_CONFIG.bak-$(date +%s)"
        (umask 077 && cp "$AGENT_CONFIG" "$old_config")
        say "kept the old config as $old_config"
    fi
fi

tmp=$(mktemp -d 2>/dev/null || mktemp -d -t tripvex)
staged="/usr/local/sbin/tripvex-agent.install"
trap 'rm -rf "$tmp" "$staged"' EXIT
trap 'exit 1' INT TERM
fetch SHA256SUMS "$tmp/SHA256SUMS"

# The server installs from the .deb or .rpm where there is one: the package
# adds the system account, the hardened unit and an owner-only config.
pkg=""
if [ "$component" = server ] && [ -n "$deb_arch" ]; then
    if command -v dpkg >/dev/null 2>&1; then
        pkg="tripvex-server_${ver}_${deb_arch}.deb"
    elif command -v rpm >/dev/null 2>&1; then
        pkg="tripvex-server-${ver}-1.${rpm_arch}.rpm"
    fi
fi

if [ -n "$pkg" ]; then
    asset="$pkg"
else
    asset="tripvex-$component-$target"
fi
fetch "$asset" "$tmp/$asset"
check_sum "$tmp/$asset" "$asset"
check_provenance "$tmp/$asset" "$asset"

if [ "$download_only" -eq 1 ]; then
    cp "$tmp/$asset" "./$asset"
    [ -n "$pkg" ] || chmod 755 "./$asset"
    say "downloaded and checked ./$asset"
    exit 0
fi

# --- install ----------------------------------------------------------------

if [ "$component" = agent ]; then
    had_config=0
    [ ! -e "$AGENT_CONFIG" ] || had_config=1
    # Started from there: hardened hosts allow no programs in /tmp (noexec).
    if [ -n "$server_url" ] || [ "$had_config" -eq 1 ]; then
        place "$tmp/$asset" "$staged"
    fi
    if [ -n "$server_url" ]; then
        # `tripvex-agent install` copies itself into place, writes the config
        # (or keeps the one that is there), registers the boot service and
        # starts it. The token goes in the environment, not on its command
        # line.
        set -- install --server "$server_url"
        [ -z "$ca_file" ] || set -- "$@" --ca-file "$ca_file"
        if ! before_0_5 "$tag"; then
            [ "$allow_http" -eq 0 ] || set -- "$@" --allow-http
            [ "$replace_config" -eq 0 ] || set -- "$@" --replace-config
        fi
        TRIPVEX_TOKEN="$token" "$staged" "$@" </dev/null
    elif [ "$had_config" -eq 1 ]; then
        # An upgrade: new binary and service, the config stays as it is.
        (unset TRIPVEX_TOKEN; "$staged" install </dev/null)
    else
        bin=/usr/local/sbin
        [ "$os" = Darwin ] && bin=/usr/local/bin
        place "$tmp/$asset" "$bin/tripvex-agent"
        link_agent
        say "installed $bin/tripvex-agent (not registered as a service)."
        say "next: tripvex-agent install --server <url>   (token in TRIPVEX_TOKEN)"
        exit 0
    fi
    link_agent
    if [ "$had_config" -eq 1 ] && [ "$replace_config" -eq 0 ]; then
        say "done: the agent is now $tag. $AGENT_CONFIG was kept (--replace-config writes a new one)."
    else
        say "done. If the server approves new agents, do that there now:"
        say "  tripvex-server agent pending, then tripvex-server agent approve <agent id>"
        say "Then check the whole path with: tripvex-agent test-alert"
    fi
    exit 0
fi

# server
upgrade=0
if command -v tripvex-server >/dev/null 2>&1; then
    upgrade=1
    say "NOTE: going back to an older version can need a backup from before this upgrade (docs/COMPATIBILITY.md)."
fi
case "$pkg" in
    *.deb)
        # An edited server.toml stays as it is, without dpkg asking: there is
        # nobody at this end of the pipe to answer. The new example is put
        # next to it as server.toml.dpkg-dist.
        chmod 755 "$tmp"
        if command -v apt-get >/dev/null 2>&1; then
            # Going back is fine when that version was asked for by name.
            DEBIAN_FRONTEND=noninteractive apt-get install -y ${version:+--allow-downgrades} \
                -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \
                "$tmp/$pkg" </dev/null
        else
            dpkg --force-confdef --force-confold -i "$tmp/$pkg" </dev/null
        fi
        ;;
    *.rpm)
        if command -v dnf >/dev/null 2>&1; then
            dnf install -y "$tmp/$pkg" </dev/null
        elif command -v yum >/dev/null 2>&1; then
            yum install -y "$tmp/$pkg" </dev/null
        else
            rpm -U "$tmp/$pkg"
        fi
        ;;
    *)
        place "$tmp/$asset" /usr/local/bin/tripvex-server
        say "installed /usr/local/bin/tripvex-server (no service registered on this system)"
        ;;
esac

if [ "$upgrade" -eq 1 ]; then
    say "done: the server is now $tag. Its configuration was kept. Check it with:"
    say "  tripvex-server check-config --config /etc/tripvex/server.toml"
    exit 0
fi
cat >&2 <<'EOF'
tripvex-install: server installed. It does not start until it is set up:

  1. a certificate (TLS), so that the token and the alerts are not readable
     on the network
  2. its secrets, from `tripvex-server gen-token`
  3. sudoedit /etc/tripvex/server.toml
  4. sudo tripvex-server check-config --config /etc/tripvex/server.toml
  5. sudo systemctl enable --now tripvex-server

Step by step: https://github.com/malak333/tripvex/blob/main/docs/GETTING-STARTED.md
Production:   https://github.com/malak333/tripvex/blob/main/docs/OPERATIONS.md
EOF
}

main "$@"
