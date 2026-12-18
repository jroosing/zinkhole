#!/bin/sh
# Releases zinkhole: sets the version in Cargo.toml and Cargo.lock, commits
# that on main, tags it, and pushes both. GitHub Actions does the rest on the
# tag (.github/workflows/ci.yml): checks, builds, and the published release.
#
#   deploy/release.sh v1.1.1
#
# Nothing is changed unless main is clean and up to date, and the tag is new.
set -eu

die() {
	echo "error: $*" >&2
	exit 1
}

usage="usage: deploy/release.sh v<major>.<minor>.<patch>, e.g. v1.1.1"
[ $# -eq 1 ] || die "$usage"
tag=$1
number='(0|[1-9][0-9]*)'
# One line only: grep would accept a match on any line.
[ "$(printf '%s\n' "$tag" | wc -l)" -eq 1 ] || die "$usage"
printf '%s\n' "$tag" | grep -Eq "^v$number\.$number\.$number\$" || die "'$tag' is not a version; $usage"
version=${tag#v}

cd "$(dirname "$0")/.."
command -v cargo >/dev/null || die "cargo is not in PATH"

branch=$(git symbolic-ref --quiet --short HEAD || echo "no branch")
[ "$branch" = main ] || die "releases are made from main, not from $branch"
[ -z "$(git status --porcelain)" ] || die "there are uncommitted changes: commit or stash them first"
git fetch --quiet origin main
git merge-base --is-ancestor FETCH_HEAD HEAD || die "main is behind origin: pull first"

# Asked of origin itself: its tags may not have been fetched.
if git rev-parse --quiet --verify "refs/tags/$tag" >/dev/null; then
	die "the tag $tag exists already"
fi
remote=$(git ls-remote --tags origin "refs/tags/$tag")
[ -z "$remote" ] || die "the tag $tag exists already on origin"

current=$(sh deploy/ci/release.sh version)
newest=$(printf '%s\n%s\n' "$current" "$version" | sort -V | tail -n 1)
[ "$newest" = "$version" ] || die "$version is older than the current version, $current"

# Until the commit, a failure puts both files back (they were clean above).
new=$(mktemp)
trap 'rm -f "$new"; git checkout --quiet HEAD -- Cargo.toml Cargo.lock' EXIT
trap 'exit 1' HUP INT TERM

# The first `version =` line is [package]'s.
awk -v version="$version" '
	!done && /^version[ \t]*=/ { print "version = \"" version "\""; done = 1; next }
	{ print }
' Cargo.toml >"$new"
cat "$new" >Cargo.toml
# Only zinkhole's own entry: the dependencies stay as they are.
cargo update --workspace --offline --quiet

sh deploy/ci/release.sh check-tag "$tag"
cargo metadata --locked --offline --format-version 1 >/dev/null || die "Cargo.lock does not match Cargo.toml"

git add Cargo.toml Cargo.lock
# Nothing to commit when the version was set before.
git diff --cached --quiet || git commit --quiet -m "Release $version"
trap - EXIT HUP INT TERM
rm -f "$new"

git tag "$tag"
git push --atomic origin main "$tag" || die "not pushed; the commit and the tag are here. Try again with:
  git push --atomic origin main $tag
or undo the tag with:
  git tag -d $tag"
echo "pushed $tag; GitHub Actions builds and publishes the release"
