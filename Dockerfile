FROM gravitl/go-builder:1.26.0 AS builder
ARG version=""
ARG revision=""
ARG commit=""
ARG build_date=""
WORKDIR /app

COPY . . 

RUN go mod tidy
# Only override main.version when an explicit version build-arg is provided.
RUN LDFLAGS="-s -w \
	-X main.buildRevision=${revision} \
	-X main.gitCommit=${commit} \
	-X main.buildDate=${build_date}"; \
	if [ -n "${version}" ]; then LDFLAGS="${LDFLAGS} -X main.version=${version}"; fi; \
	GOOS=linux CGO_ENABLED=0 /usr/local/go/bin/go build -ldflags="${LDFLAGS}" -o netclient-app .

# Use version 3.22.3 until this issue is resolved.
# https://github.com/NetworkConfiguration/openresolv/issues/45
FROM alpine:3.22.3

ARG version=""
ARG revision=""
ARG commit=""
ARG build_date=""

LABEL org.opencontainers.image.version="${version}" \
	org.opencontainers.image.revision="${commit}" \
	org.opencontainers.image.created="${build_date}" \
	org.opencontainers.image.source="https://github.com/gravitl/netclient" \
	netclient.build.revision="${revision}"

WORKDIR /root/

RUN apk add --no-cache --update \
        bash \
        iproute2 \
        wireguard-tools \
        openresolv \
        iptables \
        ip6tables \
        nftables

COPY --from=builder /app/netclient-app ./netclient
COPY --from=builder /app/scripts/netclient.sh .
RUN chmod 0755 netclient && chmod 0755 netclient.sh && ln -s /root/netclient /usr/bin/netclient

ENTRYPOINT ["/bin/bash", "./netclient.sh"]
