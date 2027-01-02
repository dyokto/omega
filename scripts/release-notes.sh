#!/usr/bin/env bash
# release-notes.sh prints the CHANGELOG.md section of a tag as GitHub release
# notes, with repository links made absolute at that tag. It fails when the
# changelog has no section for the tag.
#
#   scripts/release-notes.sh v0.19.1
set -euo pipefail

tag="${1:?usage: release-notes.sh vX.Y.Z}"

notes=$(awk -v heading="## [${tag#v}]" '
  /^## \[/ { found = index($0, heading) == 1; next }
  found' CHANGELOG.md)

if [[ -z "${notes//[[:space:]]/}" ]]; then
  echo "CHANGELOG.md has no section for ${tag}" >&2
  exit 1
fi

# Links with a scheme and in-page anchors stay as they are.
sed -E \
  -e "s|\]\(([^):#][^):]*)\)|](https://github.com/dyokto/omega/blob/${tag}/\1)|g" \
  -e '/./,$!d' <<<"$notes"
