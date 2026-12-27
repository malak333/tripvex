#!/usr/bin/env bash
# Publish a GitHub release, or finish one, without ever replacing a file that
# people may already have downloaded.
#   publish-release.sh <tag> <folder with the files> <provenance bundle> <notes.md>
#
# Safe to run again ("Re-run failed jobs"):
# - No release yet: it is built up as a draft, which nobody else can see, and
#   published only when every file is there.
# - A draft from a run that stopped halfway: filled up again and published.
# - Already published: files that are missing are added; one that is there
#   with other contents stops the job before anything is changed. (The files
#   come from this run's build jobs, so a re-run of the failed jobs has the
#   same ones. "Re-run all jobs" builds anew, and may not.)
set -euo pipefail
[ $# -eq 4 ] || { echo "usage: publish-release.sh <tag> <folder> <bundle> <notes.md>" >&2; exit 2; }
tag="$1"; dir="$2"; bundle="$3"; notes="$4"
repo="${GITHUB_REPOSITORY:?}"
bundle_name="$(basename "$bundle")"
[ -s "$dir/SHA256SUMS" ] || { echo "::error::$dir/SHA256SUMS is missing"; exit 1; }
[ -s "$bundle" ] || { echo "::error::the provenance bundle $bundle is missing"; exit 1; }

sum() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1 || shasum -a 256 "$1" | cut -d' ' -f1; }

# install.sh takes the release that GitHub calls "latest". Left alone, that is
# the one published last: a fix for an older version would then take everybody
# back to it.
publish_draft() {
  local newest latest=false
  newest="$({ awk -F'\t' '$2 == "false" && $1 ~ /^v[0-9]+\.[0-9]+\.[0-9]+$/ { print $1 }' <<<"$states"
    echo "$tag"; } | sort -V | tail -n 1)"
  if [ "$newest" = "$tag" ]; then latest=true; fi
  gh release edit "$tag" --repo "$repo" --draft=false --latest="$latest"
  echo "published $tag"
}

# Drafts are only in the list, not under their tag. An error here (network,
# permissions) stops the script; it is not taken for "no release".
states="$(gh api --paginate "repos/$repo/releases" \
  --jq '.[] | [.tag_name, (.draft | tostring), (.id | tostring)] | @tsv')"
ids=(); draft=""
while IFS=$'\t' read -r t d id; do
  [ "$t" = "$tag" ] || continue
  ids+=("$id"); draft="$d"
done <<<"$states"
if [ "${#ids[@]}" -gt 1 ]; then
  echo "::error::there are ${#ids[@]} releases (or drafts) named $tag; delete the ones that should not exist, then run this job again"
  exit 1
fi

if [ "${#ids[@]}" -eq 0 ]; then
  args=()
  if grep -q '[^[:space:]]' "$notes" 2>/dev/null; then args=(--notes-file "$notes"); fi
  gh release create "$tag" "$dir"/* "$bundle" --repo "$repo" --title "$tag" --draft \
    --verify-tag --generate-notes ${args[@]+"${args[@]}"}
  publish_draft
  exit 0
fi

if [ "$draft" = true ]; then
  echo "finishing the draft that an earlier run left"
  gh release upload "$tag" "$dir"/* "$bundle" --clobber --repo "$repo"
  publish_draft
  exit 0
fi

echo "$tag is already published: comparing its files with this build's"
assets="$(gh api --paginate "repos/$repo/releases/${ids[0]}/assets" --jq '.[] | [.name, (.digest // "")] | @tsv')"
missing=(); different=()
for f in "$dir"/*; do
  name="$(basename "$f")"
  line="$(awk -F'\t' -v n="$name" '$1 == n { print "x" $2; exit }' <<<"$assets")"
  if [ -z "$line" ]; then
    missing+=("$f")
  elif [ "$line" != "xsha256:$(sum "$f")" ]; then
    different+=("$name")
  fi
done
if [ "${#different[@]}" -gt 0 ]; then
  echo "::error::$tag is published with other contents for: ${different[*]}. Nothing was changed: people may have these files, and their checksums, already. Release a new version instead."
  exit 1
fi
# Each run signs anew, so the bundle never matches byte for byte. The one
# that is there covers these same files.
if ! awk -F'\t' -v n="$bundle_name" '$1 == n { found = 1 } END { exit !found }' <<<"$assets"; then
  missing+=("$bundle")
fi
if [ "${#missing[@]}" -gt 0 ]; then
  # Without --clobber: refuses a file that appeared in the meantime.
  gh release upload "$tag" "${missing[@]}" --repo "$repo"
  echo "added to $tag: ${missing[*]##*/}"
else
  echo "nothing to do: every file is there, unchanged"
fi
