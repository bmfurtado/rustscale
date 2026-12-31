#!/usr/bin/env bash
# Checks that a built image works the way docs/install.md says: the example
# config is valid, the server starts as the image's unprivileged user with
# the default paths, the admin CLI reaches it through `docker exec`, it
# stops cleanly when asked, and its state survives a restart.
#
#   packaging/smoke-test.sh <image>
set -euo pipefail

image=${1:?usage: smoke-test.sh <image>}
root=$(cd "$(dirname "$0")/.." && pwd)
name=rustscale-smoke-$$
work=$(mktemp -d)

cleanup() {
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker volume rm "$name" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT

echo "== the example config is valid"
docker run --rm -v "$root/config-example.toml:/etc/rustscale/config.toml:ro" "$image" configtest

# Every path is left at its default, so this also checks that the image
# provides them. No relay list and no list of newest clients is fetched:
# the test must not need the internet.
cat >"$work/config.toml" <<CONFIG
server_url = "http://127.0.0.1:8080"

[derp]
urls = []

[auto_update]
check_client_versions = false
CONFIG
chmod 0644 "$work/config.toml"

start() {
    docker run -d --name "$name" -p 127.0.0.1::8080 \
        -v "$work/config.toml:/etc/rustscale/config.toml:ro" \
        -v "$name:/var/lib/rustscale" \
        "$image" >/dev/null
    local port
    port=$(docker port "$name" 8080/tcp | head -n1 | sed 's/.*://')
    for _ in $(seq 1 50); do
        if [ "$(curl -fsS "http://127.0.0.1:$port/health" 2>/dev/null)" = ok ]; then
            return 0
        fi
        sleep 0.2
    done
    echo "the server did not answer /health:" >&2
    docker logs "$name" >&2
    return 1
}

echo "== the server starts"
start

echo "== the admin CLI works inside the container"
docker exec "$name" rustscale users create smoke
docker exec "$name" rustscale preauthkeys create --user smoke >/dev/null

echo "== the server stops when asked"
docker stop --timeout 30 "$name" >/dev/null
code=$(docker inspect --format '{{.State.ExitCode}}' "$name")
if [ "$code" != 0 ]; then
    echo "the server exited with $code instead of stopping cleanly:" >&2
    docker logs "$name" >&2
    exit 1
fi
docker rm "$name" >/dev/null

echo "== its state survives a restart"
start
# Not `grep -q`: it stops reading at the first match, and under pipefail
# the listing then fails the script when it is still writing.
docker exec "$name" rustscale --output json users list | grep '"smoke"' >/dev/null

echo "ok"
