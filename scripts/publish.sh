#!/usr/bin/env bash
set +x
set -euo pipefail
: "${GH_TOKEN:?Missing workflow package token}"
export DOCKER_CONFIG
DOCKER_CONFIG=$(mktemp -d "$RUNNER_TEMP/ntfy-registry.XXXXXX")
trap 'rm -rf "$DOCKER_CONFIG"' EXIT
printf '%s' "$GH_TOKEN" | docker login ghcr.io --username "$GITHUB_ACTOR" --password-stdin
unset GH_TOKEN

repo="ghcr.io/${GITHUB_REPOSITORY,,}"
tag="$(jq -er '.server.tag' sources.lock.json)-patch5"
image="$repo:$tag"
id=$(docker image inspect --format '{{.Id}}' ntfy:ci)
if docker buildx imagetools inspect "$image" > /dev/null 2>"$DOCKER_CONFIG/lookup"; then
    echo "Verifying existing version before updating latest"
else
    grep -Eiq 'manifest unknown|not found|404' "$DOCKER_CONFIG/lookup" || {
        cat "$DOCKER_CONFIG/lookup" >&2
        exit 1
    }
    docker tag "$id" "$image"
    docker push "$image"
fi
docker buildx imagetools inspect "$image" --format '{{json .Manifest}}' >dist/ntfy-manifest.json
digest=$(jq -er '.digest | select(test("^sha256:[0-9a-f]{64}$"))' dist/ntfy-manifest.json)
pinned="$repo@$digest"
docker pull "$pinned"
test "$(docker image inspect --format '{{.Id}}' "$pinned")" = "$id"
docker run --rm -i --network none --entrypoint sh "$pinned" -es <scripts/test-runtime.sh
docker tag "$id" "$repo:latest"
docker push "$repo:latest"
test "$(docker buildx imagetools inspect "$repo:latest" --format '{{.Manifest.Digest}}')" = "$digest"
printf '%s\n' "$image" "$pinned" | tee dist/ntfy-image.txt >>"$GITHUB_STEP_SUMMARY"
echo "$pinned"
