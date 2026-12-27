#!/usr/bin/env bash
# Tests .github/scripts/tag-image.sh against a stand-in for `docker`.
set -euo pipefail
cd "$(dirname "$0")/../.."
script="$PWD/.github/scripts/tag-image.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
fail() { echo "FAIL: $*" >&2; cat "$work/out" >&2; exit 1; }
mkdir "$work/bin" "$work/tags"
export T="$work/tags"
cat > "$work/bin/docker" <<'EOF'
#!/usr/bin/env bash
# docker buildx imagetools inspect <ref> --format ... | create --tag <ref> <image@digest>
case "$3" in
  inspect)
    [ ! -e "$T/../down" ] || { echo "ERROR: unexpected status 503" >&2; exit 1; }
    f="$T/${4##*:}"; [ -e "$f" ] || { echo "ERROR: $4: not found" >&2; exit 1; }
    case "$6" in
      "{{json .Manifest.Digest}}") echo "\"$(cat "$f")\"" ;;
      # What buildx makes of a plain {{.Manifest...}}.
      *) printf 'Name:      %s\nMediaType: application/vnd.oci.image.index.v1+json\nDigest:    %s\n' "$4" "$(cat "$f")" ;;
    esac ;;
  create) echo "${6##*@}" > "$T/${5##*:}" ;;
esac
EOF
chmod +x "$work/bin/docker"
A="sha256:$(printf 'a%.0s' $(seq 64))"; B="sha256:$(printf 'b%.0s' $(seq 64))"
tag() { PATH="$work/bin:$PATH" bash "$script" ghcr.io/o/i "$@" > "$work/out" 2>&1; }

tag "$A" v1.0.0 1.0.0 || fail "first"
[ "$(cat "$T/v1.0.0")$(cat "$T/1.0.0")" = "$A$A" ] || fail "tags wrong"
tag "$A" v1.0.0 1.0.0 || fail "again"
rm "$T/1.0.0"; tag "$A" v1.0.0 1.0.0 || fail "only one was set"
[ "$(cat "$T/1.0.0")" = "$A" ] || fail "second tag not completed"
rm "$T/v1.0.0"
if tag "$B" v1.0.0 1.0.0; then fail "moved a tag"; fi
[ "$(cat "$T/1.0.0")" = "$A" ] || fail "moved a tag"
[ ! -e "$T/v1.0.0" ] || fail "changed something before stopping"
touch "$work/down"
if tag "$A" v2.0.0; then fail "guessed while the registry was down"; fi
rm "$work/down"
if tag "" v2.0.0; then fail "empty digest"; fi
echo "tag-image: all passed"
