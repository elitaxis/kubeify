# A simulated Kubeify server for the load and chaos tests: Docker-in-Docker
# plus the kubeify-agent binary, WireGuard tools and iproute2 (the agent
# configures the mesh with `ip` and `wg`). Built on the test host by
# deploy/test/load/remote-load.sh; never published.
#
# The base is the official docker:dind image through mirror.gcr.io (Docker
# Hub rate limits; same content).
FROM mirror.gcr.io/library/docker:29-dind
RUN apk add --no-cache wireguard-tools iproute2 nftables ca-certificates
COPY kubeify-agent /usr/local/bin/kubeify-agent
COPY node-entrypoint.sh /usr/local/bin/node-entrypoint.sh
RUN chmod 0755 /usr/local/bin/kubeify-agent /usr/local/bin/node-entrypoint.sh
ENTRYPOINT ["/usr/local/bin/node-entrypoint.sh"]
