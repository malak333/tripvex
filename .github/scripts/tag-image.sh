#!/usr/bin/env bash
# Give a pushed image its tags, without ever moving a tag that exists.
#   tag-image.sh <image> <sha256:digest> <tag>...
# Safe to run again: a tag that already names this digest is left as it is.
# One that names another digest stops the job before anything is changed.
set -euo pipefail
[ $# -ge 3 ] || { echo "usage: tag-image.sh <image> <digest> <tag>..." >&2; exit 2; }
image="$1"; digest="$2"; shift 2
case "$digest" in sha256:????????????????????????????????????????????????????????????????) ;;
  *) echo "::error::not a digest: '$digest'"; exit 1 ;; esac

todo=()
for tag in "$@"; do
  # As JSON: for a plain '{{.Manifest.Digest}}' buildx before 0.33 prints the
  # whole description of the image instead.
  if out="$(docker buildx imagetools inspect "$image:$tag" --format '{{json .Manifest.Digest}}' 2>&1)"; then
    out="${out//\"/}"
    if [ "$out" = "$digest" ]; then
      echo "$image:$tag already is $digest"
    else
      echo "::error::$image:$tag already exists and is another image ($out, this build is $digest). A published version is never replaced: release a new version. If the tag was never meant to exist, delete it under Packages first."
      exit 1
    fi
  # Only a clear "there is no such tag" counts; any other trouble stops here.
  elif grep -qiE 'not found|manifest unknown' <<<"$out"; then
    todo+=("$tag")
  else
    echo "::error::cannot tell whether $image:$tag exists: $out"; exit 1
  fi
done
for tag in ${todo[@]+"${todo[@]}"}; do
  docker buildx imagetools create --tag "$image:$tag" "$image@$digest"
  echo "tagged $image:$tag"
done
