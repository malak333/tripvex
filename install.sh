#!/bin/sh
# Tripvex installer: downloads a release from GitHub, checks it against the
# release's SHA256SUMS, and installs it.
#
#   Agent (run as root):
#     curl -fsSL https://raw.githubusercontent.com/malak333/tripvex/main/install.sh \
#       | TRIPVEX_TOKEN=<agent token> sh -s -- agent --server https://tripvex.example.com:8443
#
#   Server (run as root):
#     curl -fsSL https://raw.githubusercontent.com/malak333/tripvex/main/install.sh | sh -s -- server
#
# Options:
#   --server <url>     Agent: the Tripvex server to report to
#   --token <token>    Agent: the agent token (prefer the TRIPVEX_TOKEN
#                      environment variable, which stays out of `ps`)
#   --version <vX.Y.Z> Install this release instead of the latest
#   --download-only    Download and verify into the current folder; install nothing
#
# While the repository is private, set GITHUB_TOKEN to a token that can read
# it. Without --server, the agent binary is installed but not registered as a
# service; run `tripvex-agent install --server <url>` afterwards.
set -eu

REPO="malak333/tripvex"
API="https://api.github.com/repos/$REPO"

say() { printf 'tripvex-install: %s\n' "$*" >&2; }
die() { say "error: $*"; exit 1; }

usage() {
    cat >&2 <<'EOF_USAGE'
usage: install.sh agent  --server <url> [--token <token>] [--version <vX.Y.Z>] [--download-only]
       install.sh server [--version <vX.Y.Z>] [--download-only]

The agent token can also come from TRIPVEX_TOKEN (preferred: it stays out of
`ps`). While the repository is private, set GITHUB_TOKEN.
EOF_USAGE
    exit 2
}

component=""
server_url=""
token="${TRIPVEX_TOKEN:-}"
version=""
download_only=0

while [ $# -gt 0 ]; do
    case "$1" in
        agent | server) component="$1" ;;
        --server) [ $# -ge 2 ] || die "--server needs a URL"; server_url="$2"; shift ;;
        --token) [ $# -ge 2 ] || die "--token needs a value"; token="$2"; shift ;;
        --version) [ $# -ge 2 ] || die "--version needs a tag"; version="$2"; shift ;;
        --download-only) download_only=1 ;;
        -h | --help) usage ;;
        *) die "unknown argument '$1' (try --help)" ;;
    esac
    shift
done
[ -n "$component" ] || die "say what to install: 'agent' or 'server' (try --help)"

command -v curl >/dev/null 2>&1 || die "curl is required"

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

verify() { # verify <file> <asset name>
    want=$(awk -v n="$2" '$2 == n || $2 == "*" n { print $1; exit }' "$tmp/SHA256SUMS")
    [ -n "$want" ] || die "$2 is not listed in SHA256SUMS"
    got=$(sha256 "$1")
    [ "$got" = "$want" ] || die "checksum mismatch for $2 (expected $want, got $got)"
    say "checksum ok: $2"
}

# --- what to download ---------------------------------------------------------

os=$(uname -s)
arch=$(uname -m)
case "$os/$arch" in
    Linux/x86_64 | Linux/amd64) target="x86_64-unknown-linux-musl"; deb_arch="amd64"; rpm_arch="x86_64" ;;
    Linux/aarch64 | Linux/arm64) target="aarch64-unknown-linux-musl"; deb_arch="arm64"; rpm_arch="aarch64" ;;
    Linux/i?86) target="i686-unknown-linux-musl"; deb_arch=""; rpm_arch="" ;;
    Darwin/arm64) target="aarch64-apple-darwin"; deb_arch=""; rpm_arch="" ;;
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
        die "could not read the release; while the repository is private, set GITHUB_TOKEN"
    fi
    die "could not read the release ${version:-latest}"
}
tag=$(printf '%s' "$json" | tr ',' '\n' | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1)
[ -n "$tag" ] || die "could not find the release tag"
ver=${tag#v}
say "installing tripvex-$component $tag for $target"

tmp=$(mktemp -d 2>/dev/null || mktemp -d -t tripvex)
trap 'rm -rf "$tmp"' EXIT INT TERM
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
verify "$tmp/$asset" "$asset"

if [ "$download_only" -eq 1 ]; then
    cp "$tmp/$asset" "./$asset"
    [ -n "$pkg" ] || chmod 755 "./$asset"
    say "downloaded and verified ./$asset"
    exit 0
fi

# --- install ----------------------------------------------------------------

if [ "$component" = agent ]; then
    chmod 755 "$tmp/$asset"
    if [ -n "$server_url" ]; then
        # `tripvex-agent install` copies itself into place, writes the config,
        # registers the boot service and starts it. The token goes in the
        # environment, not on its command line.
        TRIPVEX_TOKEN="$token" "$tmp/$asset" install --server "$server_url"
        say "done. Check the whole path with: tripvex-agent test-alert"
    else
        bin=/usr/sbin
        [ "$os" = Darwin ] && bin=/usr/local/bin
        mkdir -p "$bin"
        cp "$tmp/$asset" "$bin/tripvex-agent"
        say "installed $bin/tripvex-agent (not registered as a service)."
        say "next: tripvex-agent install --server <url>   (token in TRIPVEX_TOKEN)"
    fi
    exit 0
fi

# server
case "$pkg" in
    *.deb)
        if command -v apt-get >/dev/null 2>&1; then
            apt-get install -y "$tmp/$pkg"
        else
            dpkg -i "$tmp/$pkg"
        fi
        ;;
    *.rpm)
        if command -v dnf >/dev/null 2>&1; then
            dnf install -y "$tmp/$pkg"
        elif command -v yum >/dev/null 2>&1; then
            yum install -y "$tmp/$pkg"
        else
            rpm -U "$tmp/$pkg"
        fi
        ;;
    *)
        mkdir -p /usr/local/bin
        cp "$tmp/$asset" /usr/local/bin/tripvex-server
        chmod 755 /usr/local/bin/tripvex-server
        say "installed /usr/local/bin/tripvex-server (no service registered on this system)"
        ;;
esac

cat >&2 <<'EOF'
tripvex-install: server installed. It does not start until you set its secrets:

  tripvex-server gen-token                  # three times: agent token, audit key, agent key secret
  sudoedit /etc/tripvex/server.toml         # tokens, TLS, storage, notifiers
  tripvex-server check-config --config /etc/tripvex/server.toml
  tripvex-server test-notify  --config /etc/tripvex/server.toml
  tripvex-server api-key create --name admin --role admin --config /etc/tripvex/server.toml
  systemctl enable --now tripvex-server

Production guide: https://github.com/malak333/tripvex/blob/main/docs/OPERATIONS.md
EOF
