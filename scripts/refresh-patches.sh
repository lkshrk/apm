#!/bin/sh
# Usage: scripts/refresh-patches.sh <old upstream version>. Run after `make checkouts` when `make patches` failed.
# Re-applies patches/ onto the new tag with a three-way merge and re-exports them; exits 1 on a real conflict.
set -eu

old=${1:?usage: refresh-patches.sh <old upstream version>}
new=$(sed -n 's/^APM_VERSION = //p' Makefile)
checkout=checkouts/apm
git="git -C $checkout -c user.name=lk-build -c user.email=lk-build@localhost"

$git am --abort 2>/dev/null || true
# The three-way merge needs the blobs the patches were made against.
$git fetch --quiet --depth 1 origin "refs/tags/v$old:refs/tags/v$old"
if ! $git am --quiet -3 --committer-date-is-author-date "$(pwd)"/patches/*.patch; then
  $git am --show-current-patch=diff >/dev/null 2>&1 && failed=$($git am --show-current-patch=raw | sed -n 's/^Subject: //p' | head -1)
  $git am --abort || true
  printf '%s\n' "conflict: '${failed:-unknown patch}' does not apply to v$new, even with a three-way merge" >&2
  exit 1
fi
rm -f patches/*.patch
$git format-patch --quiet --no-signature --zero-commit --abbrev=10 -o "$(pwd)/patches" "v$new..HEAD"
printf '%s\n' "refreshed patches/ for v$new (from v$old):" && ls patches
