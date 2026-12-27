#!/usr/bin/env bash
# Everything CI and the Dockerfile take from elsewhere is pinned: actions to a
# full commit with the version next to it, container images to a digest.
set -euo pipefail
cd "$(dirname "$0")/../.."
bad=0
report() { echo "::error::$1 is not pinned: $2"; bad=1; }

while IFS= read -r line; do
  [[ $line =~ uses:\ +(\./|[^@[:space:]]+@[0-9a-f]{40}\ +#\ v[0-9]) ]] || report "an action" "$line"
done < <(grep -nE '^[[:space:]]*(- )?uses:' .github/workflows/*.yml)

while IFS= read -r line; do
  [[ $line == *@sha256:* ]] || report "a container image" "$line"
done < <(grep -nE '(^[[:space:]]*(image|UBUNTU|ALPINE): +[^ ]|driver-opts: image=|\bimage: "|goreleaser/nfpm)' .github/workflows/*.yml)

# Stages of the Dockerfile itself and `scratch` need no pin.
stages="$(awk 'toupper($1) == "FROM" { print $NF }' Dockerfile)"
while read -r _ from _; do
  [ "$from" = scratch ] && continue
  grep -qxF -- "$from" <<<"$stages" && continue
  [[ $from == *@sha256:* ]] || report "the Dockerfile's base" "$from"
done < <(grep -iE '^FROM ' Dockerfile)

[ "$bad" = 0 ] && echo "all actions and images are pinned"
exit "$bad"
