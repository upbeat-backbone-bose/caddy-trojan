# Minimal Caddy image with this repository's caddy-trojan plugin.
#
# Unlike the top-level Dockerfile this image ships the trojan plugin only,
# without the DNS provider and other optional modules. That keeps the build
# short and the image small.
#
# The plugin is compiled from the source tree copied into this image. It is
# never fetched from the upstream repository: the upstream module path is a
# different repository, so pulling it would silently ship upstream code
# instead of the fixes made here.
#
# Build context is the repository root:
#   docker build -f Dockerfiles/Dockerfile -t caddy-trojan-minimal .

FROM golang:1.26.11-alpine AS builder

# Pinned so the image is reproducible instead of tracking whatever caddy
# released most recently at build time.
ARG CADDY_VERSION=v2.11.9

# Set by buildx for the target platform. Empty for a plain "docker build",
# in which case the host architecture is used.
ARG TARGETARCH

COPY . /src
WORKDIR /src

RUN set -e \
    && apk add --no-cache git \
    && go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest \
    && GOOS=linux GOARCH=${TARGETARCH:-$(go env GOARCH)} \
       xcaddy build "${CADDY_VERSION}" --output /caddy \
        --with github.com/upbeat-backbone-bose/caddy-trojan=. \
    && /caddy version \
    && go version -m /caddy | grep -q 'github.com/upbeat-backbone-bose/caddy-trojan'


FROM alpine

LABEL maintainer="upbeat-backbone-bose"

# See https://caddyserver.com/docs/conventions#file-locations for details
ENV XDG_CONFIG_HOME=/config
ENV XDG_DATA_HOME=/data

ENV TZ=Asia/Shanghai

ENV MYPASSWD=123456 \
    MYDOMAIN=1.1.1.1.nip.io

COPY --from=builder /caddy /usr/bin/caddy
COPY Dockerfiles/docker_entrypoint.sh /docker_entrypoint.sh

RUN set -e \
    && apk upgrade \
    && apk add bash tzdata ca-certificates \
    && mkdir -p /etc/caddy /usr/share/caddy \
    && chmod +x /docker_entrypoint.sh \
    && ln -sf /usr/share/zoneinfo/${TZ} /etc/localtime \
    && echo ${TZ} > /etc/timezone \
    && rm -rf /var/cache/apk/*

VOLUME /config
VOLUME /data

EXPOSE 80
EXPOSE 443

ENTRYPOINT ["/docker_entrypoint.sh"]
