#!/usr/bin/env bash
set -euo pipefail

project=${1:?Missing source project}
dest=${2:?Missing source directory}
lock=${3:-sources.lock.json}
if [[ -e "$dest" || -L "$dest" ]]; then
  echo 'Source destination already exists' >&2
  exit 1
fi

repository=$(jq -er --arg project "$project" '.[$project].repository' "$lock")
tag=$(jq -er --arg project "$project" '.[$project].tag' "$lock")
commit=$(jq -er --arg project "$project" '.[$project].commit | select(test("^[0-9a-f]{40}$"))' "$lock")
git -c core.autocrlf=false clone --depth 1 --branch "$tag" -- "$repository" "$dest"
if [[ $(git -C "$dest" rev-parse HEAD) != "$commit" ]]; then
  echo 'Upstream tag did not resolve to the locked commit' >&2
  exit 1
fi
git -C "$dest" submodule update --init --recursive
