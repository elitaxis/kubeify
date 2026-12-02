#!/bin/sh
# Runs ON the test server (piped in by deploy/test/remote.sh): starts a
# loopback-only registry and fills it with the Kubeify images (loaded with
# docker load) and the release's pinned Postgres/Traefik digests. Prints
# `server=<digest>` and `web=<digest>`. Every image it creates is listed in
# $R/images-created for cleanup.
set -eu
: "${R:?}" "${REG:?}" "${REGISTRY_IMAGE:?}" "${SERVER_IMAGE:?}" "${WEB_IMAGE:?}"

docker run -d --name kubeify-remote-test-registry -p "$REG:5000" "$REGISTRY_IMAGE" >/dev/null
echo "$REGISTRY_IMAGE" >>"$R/images-created"
i=0
until wget -q -O /dev/null "http://$REG/v2/" 2>/dev/null || curl -fsS "http://$REG/v2/" >/dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -lt 30 ] || { echo "registry did not start" >&2; exit 1; }
  sleep 1
done

push() { # <image> <path>
  docker tag "$1" "$REG/$2:test"
  printf '%s\n%s\n' "$REG/$2:test" "$1" >>"$R/images-created"
  docker push -q "$REG/$2:test" >/dev/null
  docker buildx imagetools inspect "$REG/$2:test" --format '{{json .Manifest}}' |
    sed -n 's/.*"digest": *"\(sha256:[0-9a-f]*\)".*/\1/p' | head -n 1
}
echo "server=$(push "$SERVER_IMAGE" elitaxis/kubeify-server)"
echo "web=$(push "$WEB_IMAGE" elitaxis/kubeify-web)"

# Third-party images keep their multi-arch index digests ($R/deps lines:
# `library/postgres:16-alpine@sha256:...`).
while read -r line; do
  [ -n "$line" ] || continue
  path=${line%%@*}
  digest=${line#*@}
  docker buildx imagetools create -t "$REG/$path" "mirror.gcr.io/${path%%:*}@$digest" >/dev/null
  # The installer pulls it by digest from here; remove that copy afterwards.
  echo "$REG/${path%%:*}@$digest" >>"$R/images-created"
  got=$(docker buildx imagetools inspect "$REG/$path" --format '{{json .Manifest}}' |
    sed -n 's/.*"digest": *"\(sha256:[0-9a-f]*\)".*/\1/p' | head -n 1)
  [ "$got" = "$digest" ] || { echo "digest of $path changed while mirroring" >&2; exit 1; }
done <"$R/deps"
