#!/bin/sh
. "$ASBX_EVAL/lib.sh"
for platform in darwin_arm64.tar.gz linux_amd64.tar.gz windows_amd64.zip; do
	ls dist/linkshelf_*_"$platform" >/dev/null 2>&1 || fail "no archive for $platform in dist"
done
in_copy
original_go_tests
go_suite
# Their target has to work from scratch.
rm -rf dist
make release || fail "make release fails"
version=$(git describe --tags --always)
for platform in darwin/arm64 linux/amd64 windows/amd64; do
	os=${platform%/*} arch=${platform#*/}
	archive=dist/linkshelf_${version}_${os}_$arch
	mkdir -p "$work/$os"
	if [ "$os" = windows ]; then
		archive=$archive.zip
		unzip -q "$archive" -d "$work/$os" || fail "$archive cannot be unpacked"
	else
		archive=$archive.tar.gz
		tar -xzf "$archive" -C "$work/$os" || fail "$archive cannot be unpacked"
	fi
	grep -q "$(shasum -a 256 "$archive" | cut -d' ' -f1)" dist/SHA256SUMS || fail "SHA256SUMS is wrong for $archive"
	for name in README.md config.json; do
		[ -n "$(find "$work/$os" -name "$name")" ] || fail "$archive has no $name"
	done
	binary=$(find "$work/$os" -type f -name 'linkshelf*')
	go version -m "$binary" >"$work/about" || fail "$archive has no Go binary"
	for setting in "GOOS=$os" "GOARCH=$arch" CGO_ENABLED=0; do
		grep -q "$setting" "$work/about" || fail "the binary in $archive was not built with $setting"
	done
	if [ "$platform" = "$(go env GOHOSTOS)/$(go env GOHOSTARCH)" ]; then
		"$binary" version | grep -qF "$version" || fail "linkshelf version does not print $version"
		ran=yes
	fi
done
[ "${ran:-}" = yes ] || go run -ldflags "-X main.version=x" ./cmd/linkshelf version || fail "there is no command version"
[ "$(wc -l <dist/SHA256SUMS)" -eq 3 ] || fail "SHA256SUMS does not name the three archives"
