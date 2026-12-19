#!/bin/sh
# Release steps for GitHub Actions (see .github/workflows/ci.yml and
# docs/adr/0001). Run from the repository root; every step also works locally.
#
#   deploy/ci/release.sh version            print the version from Cargo.toml
#   deploy/ci/release.sh check-tag TAG      fail unless TAG is v<that version>
#   deploy/ci/release.sh binary             build dist/zinkhole-x86_64-linux-musl
#                                           (on an x86_64 machine)
#   deploy/ci/release.sh bundle             add the scripts, the deploy bundle,
#                                           LICENSE and SHA256SUMS to dist/
#   deploy/ci/release.sh publish [--dry-run]  upload dist/ and create the release
#
# publish needs the gh CLI, GH_TOKEN and GITHUB_REF_NAME (the tag).
set -eu

dist=dist
binary=zinkhole-x86_64-linux-musl

die() {
	echo "error: $*" >&2
	exit 1
}

# The package version: the first `version =` line, which is [package]'s.
version() {
	v=$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([0-9][0-9A-Za-z.+-]*\)".*/\1/p' Cargo.toml | head -n 1)
	[ -n "$v" ] || die "cannot read the version from Cargo.toml"
	echo "$v"
}

check_tag() {
	[ $# -eq 1 ] || die "usage: release.sh check-tag TAG"
	want="v$(version)"
	[ "$1" = "$want" ] || die "tag $1 does not match Cargo.toml: expected $want (bump the version, commit, and tag again)"
	echo "tag $1 matches Cargo.toml"
}

# The static musl binary. Built on an x86_64 machine, so aws-lc's C parts need
# only musl-gcc (musl-tools), no cross-compiler.
binary() {
	target=x86_64-unknown-linux-musl
	cargo build --release --locked --target "$target"
	mkdir -p "$dist"
	install -m 755 "target/$target/release/zinkhole" "$dist/$binary"
	echo "built $dist/$binary ($(version))"
}

bundle() {
	[ -e "$dist/$binary" ] || die "missing $dist/$binary: run 'binary' first"
	# The container's updater travels with the release it belongs to; `update`
	# fetches it from there (docs/adr/0001). The Proxmox install scripts
	# themselves are served from the repository, as the community-scripts
	# engine expects (deploy/proxmox/ct, deploy/proxmox/install).
	install -m 755 deploy/proxmox/update.sh "$dist/update.sh"
	# MIT asks for the notice to accompany copies of the software.
	install -m 644 LICENSE "$dist/LICENSE"
	# What deploy/install.sh needs next to it. The Proxmox installer and `update`
	# use it instead of GitHub's source archive, which has no checksum we control.
	tar -czf "$dist/zinkhole-deploy.tar.gz" deploy/install.sh deploy/zinkhole.service deploy/openrc/zinkhole config.example.toml
	(cd "$dist" && rm -f SHA256SUMS && sha256sum -- * >SHA256SUMS.tmp && mv SHA256SUMS.tmp SHA256SUMS)
	echo "bundled $(version):"
	(cd "$dist" && ls -l)
}

# What CHANGELOG.md says about VERSION, if anything: the lines below its
# "## VERSION" heading, up to the next one.
changes() {
	awk -v heading="## $1" '
		/^## / { found = ($0 == heading); next }
		found && (started || NF) { started = 1; print }
	' CHANGELOG.md
}

publish() {
	dry=no
	[ "${1:-}" = "--dry-run" ] && dry=yes
	[ -e "$dist/SHA256SUMS" ] || die "run 'bundle' first"
	tag=${GITHUB_REF_NAME:?}
	check_tag "$tag"
	v=$(version)
	changes=$(changes "$v")
	notes="${changes:-zinkhole $v}

Verify downloads with SHA256SUMS."
	if [ "$dry" = yes ]; then
		for file in "$dist"/*; do
			echo "would upload $(basename "$file")"
		done
		echo "would create release $tag:"
		echo "$notes"
		return 0
	fi
	# gh reads GH_TOKEN. Release assets are served at
	# .../releases/latest/download/<name> and .../releases/download/<tag>/<name>.
	gh release create "$tag" "$dist"/* --verify-tag --title "$tag" --notes "$notes"
	echo "released $tag"
}

[ $# -ge 1 ] || die "usage: release.sh version|check-tag|binary|bundle|publish"
cmd=$1
shift
case "$cmd" in
version) version ;;
check-tag) check_tag "$@" ;;
binary) binary ;;
bundle) bundle ;;
publish) publish "$@" ;;
*) die "unknown command '$cmd'" ;;
esac
