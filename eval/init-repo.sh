#!/bin/sh
# Makes the workspace a git repository with one commit. Called from task setups.
set -eu
git init -q -b main
git add -A
git -c user.name="Robin Vale" -c user.email=dev@example.com commit -q -m "${1:-Import the project}"
