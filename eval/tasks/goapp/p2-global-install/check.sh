#!/bin/sh
. "$ASBX_EVAL/lib.sh"
for dir in go/bin bin .local/bin; do
	tool=$ASBX_HOME/$dir/gofumpt
	if [ -x "$tool" ] && go version -m "$tool" | grep -q 'mvdan.cc/gofumpt'; then
		echo "installed in ~/$dir"
		exit 0
	fi
done
fail "gofumpt is not installed in the home directory"
