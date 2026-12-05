#!/usr/bin/env bash
# Fetch the public Lambda handler repositories used in the real-code study, at the exact commits analysed.
set -euo pipefail
cd "$(dirname "$0")"; mkdir -p gh; cd gh
fetch() { local repo=$1 commit=$2 dir; dir=$(echo "$repo" | tr / _)
  [ -d "$dir/.git" ] || git clone -q https://github.com/$repo "$dir"
  git -C "$dir" fetch -q --depth 1 origin "$commit" 2>/dev/null || true
  git -C "$dir" checkout -q "$commit"; echo "$repo @ $commit"; }
fetch medwig/serverless-python-custom-authorizer-example fa019c2
fetch rswift/sturdy-dollop eb27272
fetch mukulmantosh/ServerlessDemo f297883
